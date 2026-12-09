//! Private IPC used by the fixed Clash of Rust Windows network service.

use meow_listener::managed_application::ManagedApplicationListener;
use meow_tunnel::{managed_application::ManagedApplicationIngress, Tunnel};
use std::{io, os::windows::io::AsRawHandle, ptr, sync::Arc, time::Duration};
use tokio::{
    io::{duplex, split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient},
    task::{AbortHandle, JoinSet},
    time::{sleep, sleep_until, timeout, Instant},
};
use uuid::Uuid;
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
const HANDSHAKE: Duration = Duration::from_secs(8);
const HEARTBEAT: Duration = Duration::from_secs(5);
const MAX_HANDLERS: usize = 64;
const MAX_RECORDS: u32 = 64 * 1024;
const FRAME: usize = 8192;

pub(super) struct ProcessBridge(AbortHandle);

impl Drop for ProcessBridge {
    fn drop(&mut self) {
        self.0.abort();
    }
}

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
    Ok(Some(ProcessBridge(task.abort_handle())))
}

fn valid_instance(instance: &str) -> bool {
    instance.len() == 32
        && instance
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

async fn run(tunnel: Tunnel, peer: Arc<ServicePeer>, pipe: String) -> io::Result<()> {
    let mut control = timeout(HANDSHAKE, connect(&peer, &format!("{pipe}.control"))).await??;
    let (generation, require_image) = timeout(HANDSHAKE, prepare(&mut control)).await??;
    let expiry = Instant::now() + Duration::from_secs(12 * 60 * 60);
    let (mut ingress, transport) =
        ManagedApplicationIngress::prepare(&tunnel, generation, expiry, require_image);
    timeout(Duration::from_secs(30), async {
        control.write_all(generation.as_bytes()).await?;
        let mut activate = [0u8; 4];
        control.read_exact(&mut activate).await?;
        if &activate != b"ACT1" {
            return Err(denied());
        }
        ingress.activate()?;
        control.write_all(generation.as_bytes()).await
    })
    .await??;

    // Every OS pipe has already been authenticated in connect before any
    // bytes reach the private stream and the local duplex has no other peer.
    let listener = Arc::new(ManagedApplicationListener::new(
        transport,
        |_: &tokio::io::DuplexStream| Ok(()),
    ));
    tokio::select! {
        _ = sleep_until(expiry) => Err(io::Error::new(
            io::ErrorKind::TimedOut, "Windows capture lease expired"
        )),
        result = heartbeat(control) => result,
        result = flows(peer, format!("{pipe}.flow"), listener) => result,
    }
}

async fn prepare(control: &mut NamedPipeClient) -> io::Result<(Uuid, bool)> {
    let mut packet = [0u8; 21];
    control.read_exact(&mut packet).await?;
    if &packet[..4] != b"CWP1" || packet[20] > 1 {
        return Err(denied());
    }
    let generation = Uuid::from_slice(&packet[4..20]).map_err(|_| denied())?;
    if generation.is_nil() {
        return Err(denied());
    }
    Ok((generation, packet[20] == 1))
}

async fn heartbeat(mut control: NamedPipeClient) -> io::Result<()> {
    loop {
        if timeout(HEARTBEAT, control.read_u8()).await?? != 1 {
            return Err(denied());
        }
        timeout(HEARTBEAT, control.write_u8(1)).await??;
    }
}

async fn flows<A>(
    peer: Arc<ServicePeer>,
    path: String,
    listener: Arc<ManagedApplicationListener<A>>,
) -> io::Result<()>
where
    A: Fn(&tokio::io::DuplexStream) -> io::Result<()> + Send + Sync + 'static,
{
    let mut active = JoinSet::new();
    loop {
        tokio::select! {
            joined = active.join_next(), if !active.is_empty() => { let _ = joined; }
            pipe = connect(&peer, &path), if active.len() < MAX_HANDLERS => {
                let mut pipe = pipe?;
                let listener = listener.clone();
                active.spawn(async move {
                    let records = timeout(HANDSHAKE, read_records(&mut pipe)).await??;
                    let (core, adapter) = duplex(16 * 1024);
                    let (adapter_read, adapter_write) = split(adapter);
                    let (pipe_read, pipe_write) = split(pipe);
                    meow_common::socket_protect::with_windows_redirect_records(
                        records,
                        async {
                            tokio::try_join!(
                                listener.serve(core),
                                write_body(adapter_read, pipe_write),
                                read_body(pipe_read, adapter_write),
                            ).map(|_| ())
                        },
                    ).await
                });
            }
        }
    }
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
