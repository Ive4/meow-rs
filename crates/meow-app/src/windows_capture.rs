//! Private IPC used by the fixed Clash of Rust Windows network service.

use crate::capture_bridge::{
    run_bounded_flows, run_session, ProcessBridge, HANDSHAKE, HEARTBEAT, LEASE_DURATION,
    MAX_HANDLERS,
};
use meow_listener::managed_application::ManagedApplicationListener;
use meow_tunnel::Tunnel;
use std::{io, os::windows::io::AsRawHandle, ptr, sync::Arc, time::Duration};
use tokio::{
    io::{duplex, split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient},
    time::{sleep, timeout},
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, WAIT_TIMEOUT},
    Storage::FileSystem::SECURITY_IDENTIFICATION,
    System::{
        Pipes::GetNamedPipeServerProcessId,
        Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
            SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
            SERVICE_STATUS_PROCESS,
        },
        Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
    },
};

const PIPE_PREFIX: &str = r"\\.\pipe\ClashOfRust.Capture.";
const MAX_RECORDS: u32 = 64 * 1024;
const FRAME: usize = 8192;

pub(super) fn start(tunnel: &Tunnel) -> io::Result<Option<ProcessBridge>> {
    let Some(instance) = std::env::var_os("MEOW_CLASH_CAPTURE_INSTANCE") else {
        return Ok(None);
    };
    let instance = instance.to_str().ok_or_else(denied)?;
    if !valid_instance(instance) {
        return Err(denied());
    }
    let pipe = format!("{PIPE_PREFIX}{instance}");
    let tunnel = tunnel.clone();
    let service = Arc::new(ServicePeer::open()?);
    let task = tokio::spawn(async move {
        // The fixed helper observes control channel closure. Do not log
        // flow metadata or the private instance name on rejection.
        let _ = run(tunnel, service, pipe).await;
    });
    Ok(Some(ProcessBridge::new(task.abort_handle())))
}

fn valid_instance(instance: &str) -> bool {
    instance.len() == 32
        && instance
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

async fn run(tunnel: Tunnel, peer: Arc<ServicePeer>, pipe: String) -> io::Result<()> {
    let control = timeout(HANDSHAKE, connect(&peer, &format!("{pipe}.control"))).await??;
    let flow_pipe = format!("{pipe}.flow");
    run_session(
        tunnel,
        control,
        LEASE_DURATION,
        HEARTBEAT,
        "Windows capture lease expired",
        denied,
        move |transport| async move {
            // Every OS pipe has already been authenticated in connect before any
            // bytes reach the private stream and the local duplex has no other peer.
            let listener = Arc::new(ManagedApplicationListener::new(
                transport,
                |_: &tokio::io::DuplexStream| Ok(()),
            ));
            flows(peer, flow_pipe, listener).await
        },
    )
    .await
}

async fn flows<A>(
    peer: Arc<ServicePeer>,
    path: String,
    listener: Arc<ManagedApplicationListener<A>>,
) -> io::Result<()>
where
    A: Fn(&tokio::io::DuplexStream) -> io::Result<()> + Send + Sync + 'static,
{
    run_bounded_flows(
        MAX_HANDLERS,
        || connect(&peer, &path),
        move |mut pipe| {
            let listener = Arc::clone(&listener);
            async move {
                let records = timeout(HANDSHAKE, read_records(&mut pipe)).await??;
                let (core, adapter) = duplex(16 * 1024);
                let (adapter_read, adapter_write) = split(adapter);
                let (pipe_read, pipe_write) = split(pipe);
                meow_common::socket_protect::with_windows_redirect_records(records, async {
                    tokio::try_join!(
                        listener.serve(core),
                        write_body(adapter_read, pipe_write),
                        read_body(pipe_read, adapter_write),
                    )
                    .map(|_| ())
                })
                .await
            }
        },
    )
    .await
}

async fn write_body(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let mut buffer = [0; FRAME];
    loop {
        let size = read.read(&mut buffer).await?;
        write.write_u16(size as u16).await?;
        if size == 0 {
            return Ok(());
        }
        write.write_all(&buffer[..size]).await?;
    }
}

async fn read_body(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let mut buffer = [0; FRAME];
    loop {
        let size = read.read_u16().await? as usize;
        if size > buffer.len() {
            return Err(denied());
        }
        if size == 0 {
            return write.shutdown().await;
        }
        read.read_exact(&mut buffer[..size]).await?;
        write.write_all(&buffer[..size]).await?;
    }
}

async fn read_records(pipe: &mut NamedPipeClient) -> io::Result<Vec<u8>> {
    let length = pipe.read_u32().await?;
    if length == 0 || length > MAX_RECORDS {
        return Err(denied());
    }
    let mut records = vec![0; length as usize];
    pipe.read_exact(&mut records).await?;
    Ok(records)
}

async fn connect(peer: &ServicePeer, path: &str) -> io::Result<NamedPipeClient> {
    loop {
        // Limit SQOS before any identity check. Connecting as SYSTEM to a
        // squatted pipe must not let the other server impersonate this core.
        match ClientOptions::new()
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(path)
        {
            Ok(pipe) => {
                peer.verify(&pipe)?;
                return Ok(pipe);
            }
            Err(error)
                if matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(ERROR_FILE_NOT_FOUND | ERROR_PIPE_BUSY)
                ) =>
            {
                sleep(Duration::from_millis(20)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

struct ServiceHandle(SC_HANDLE);

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: This guard owns a non-null SCM handle from a successful open.
        unsafe { CloseServiceHandle(self.0) };
    }
}

struct ServicePeer {
    process: std::os::windows::io::OwnedHandle,
    pid: u32,
}

impl ServicePeer {
    fn open() -> io::Result<Self> {
        use std::os::windows::io::FromRawHandle;
        // SAFETY: Null machine and database select the local active SCM.
        let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return Err(io::Error::last_os_error());
        }
        let manager = ServiceHandle(manager);
        let name: Vec<_> = "ClashOfRust.Network".encode_utf16().chain([0]).collect();
        // SAFETY: The SCM handle is live and the fixed name is terminated.
        let handle = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let service = ServiceHandle(handle);
        let mut state = SERVICE_STATUS_PROCESS::default();
        let mut bytes = 0;
        // SAFETY: The structure and byte count are writable. The fixed
        // info-level requires exactly this structure type.
        if unsafe {
            QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                (&raw mut state).cast(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &raw mut bytes,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if state.dwCurrentState != SERVICE_RUNNING || state.dwProcessId == 0 {
            return Err(denied());
        }
        // SAFETY: Querying the local SCM supplies the PID. The non-inheritable
        // process handle pins the instance during verification.
        let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, state.dwProcessId) };
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            // SAFETY: The successful OpenProcess handle is transferred once.
            process: unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(process) },
            pid: state.dwProcessId,
        })
    }

    fn verify(&self, pipe: &NamedPipeClient) -> io::Result<()> {
        let mut pid = 0;
        // SAFETY: The client keeps its connected handle alive while the API
        // writes the peer PID. The retained process handle is valid for the
        // zero-time wait, which rejects a service in rundown.
        if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0
            || pid != self.pid
            || unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } != WAIT_TIMEOUT
        {
            return Err(denied());
        }
        Ok(())
    }
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unauthenticated Windows capture peer",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use tokio::net::windows::named_pipe::ServerOptions;
    use uuid::Uuid;

    #[tokio::test]
    async fn windows_capture_requires_the_expected_pipe_server() {
        let name = format!("{PIPE_PREFIX}test.{}", Uuid::new_v4());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&name)
            .unwrap();
        let pid = std::process::id();
        // SAFETY: The test obtains a fresh wait-only handle to the current
        // process, which remains alive throughout the local pipe fixture.
        let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        assert!(!raw.is_null());
        let mut expected = ServicePeer {
            // SAFETY: The successful OpenProcess handle is adopted once.
            process: unsafe { OwnedHandle::from_raw_handle(raw) },
            pid,
        };
        let pipe = connect(&expected, &name).await.unwrap();
        server.connect().await.unwrap();
        assert!(expected.verify(&pipe).is_ok());
        expected.pid = pid.wrapping_add(1);
        assert_eq!(
            expected.verify(&pipe).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn windows_capture_closes_only_one_tcp_direction_at_a_time() {
        let (mut app, adapter) = duplex(1024);
        let (mut wire, relay) = duplex(1024);
        let (app_read, app_write) = split(adapter);
        let (relay_read, relay_write) = split(relay);
        let bridge = async {
            tokio::try_join!(
                read_body(relay_read, app_write),
                write_body(app_read, relay_write),
            )
            .unwrap();
        };
        let socket = async {
            let mut request = Vec::new();
            app.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            app.write_all(b"response").await.unwrap();
            app.shutdown().await.unwrap();
        };
        let host = async {
            wire.write_all(b"\0\x07request\0\0").await.unwrap();
            let mut response = [0; 12];
            wire.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"\0\x08response\0\0");
        };
        timeout(Duration::from_secs(2), async {
            tokio::join!(bridge, socket, host);
        })
        .await
        .unwrap();
    }
}
