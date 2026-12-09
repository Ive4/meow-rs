//! Private IPC used by the Clash of Rust Unix network helper (Linux & macOS).

use crate::capture_bridge::{
    run_bounded_flows, run_session, validate_ancestor_dir_security, validate_parent_dir_security,
    validate_socket_security, validate_unix_socket_path_syntax, PeerCredentials, PeerPolicy,
    ProcessBridge, HANDSHAKE, HEARTBEAT, LEASE_DURATION, MAX_HANDLERS,
};
use meow_listener::managed_application::ManagedApplicationListener;
use meow_tunnel::Tunnel;
use parking_lot::Mutex;
use std::{
    ffi::{CString, OsStr},
    fs::{self, Permissions},
    io,
    mem::size_of,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use tokio::{
    net::{UnixListener, UnixStream},
    time::timeout,
};

pub(super) fn start(tunnel: &Tunnel) -> io::Result<Option<ProcessBridge>> {
    start_with_env(
        tunnel,
        std::env::var_os("MEOW_CLASH_CAPTURE_SOCKET").as_deref(),
        std::env::var_os("MEOW_CLASH_CAPTURE_PEER_PID").as_deref(),
    )
}

fn start_with_env(
    tunnel: &Tunnel,
    raw_socket: Option<&OsStr>,
    raw_peer_pid: Option<&OsStr>,
) -> io::Result<Option<ProcessBridge>> {
    let Some(raw_socket) = raw_socket else {
        return Ok(None);
    };
    let expected_pid = PeerPolicy::parse_expected_pid(raw_peer_pid, denied)?;
    let socket_path = PathBuf::from(raw_socket);
    if !validate_unix_socket_path_syntax(socket_path.as_os_str().as_bytes(), sun_path_capacity()) {
        return Err(denied());
    }
    // SAFETY: `geteuid` has no preconditions and always succeeds.
    let euid = unsafe { libc::geteuid() };
    let policy = PeerPolicy::new(euid, expected_pid);
    let (listener, guard) = bind_socket(&socket_path, euid)?;
    let guard = Arc::new(Mutex::new(Some(guard)));
    let task_guard = Arc::clone(&guard);
    let drop_guard = Arc::clone(&guard);
    let tunnel = tunnel.clone();
    let task = tokio::spawn(async move {
        let _cleanup = GuardCleanup(task_guard);
        // The host observes control channel closure. Do not log flow
        // metadata or the private socket path on rejection.
        let _ = run(tunnel, listener, policy).await;
    });
    Ok(Some(ProcessBridge::with_cleanup(
        task.abort_handle(),
        move || {
            let guard = drop_guard.lock().take();
            drop(guard);
        },
    )))
}

fn sun_path_capacity() -> usize {
    // SAFETY: `sockaddr_un` is a plain C struct of integers and byte arrays.
    unsafe { std::mem::zeroed::<libc::sockaddr_un>() }
        .sun_path
        .len()
        - 1
}

fn bind_socket(socket_path: &Path, euid: u32) -> io::Result<(UnixListener, UnixSocketGuard)> {
    let parent = socket_path.parent().ok_or_else(denied)?;
    validate_ancestors(parent)?;
    validate_parent(parent, euid)?;

    match fs::symlink_metadata(socket_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(denied()),
    }

    let (listener, staging, ident) = bind_staging_socket(parent, euid)?;
    if let Err(err) = rename_no_replace(&staging, socket_path) {
        let _ = fs::remove_file(&staging);
        return Err(err);
    }
    let guard = UnixSocketGuard {
        path: Some(socket_path.to_path_buf()),
        ident,
    };
    let Ok(published) = fs::symlink_metadata(socket_path) else {
        return Err(denied());
    };
    if published.file_type().is_symlink()
        || !published.file_type().is_socket()
        || (published.dev(), published.ino()) != ident
        || !validate_socket_security(published.uid(), euid, published.mode())
    {
        return Err(denied());
    }
    Ok((listener, guard))
}

fn validate_ancestors(parent: &Path) -> io::Result<()> {
    for ancestor in parent.ancestors().skip(1) {
        let md = fs::symlink_metadata(ancestor).map_err(|_| denied())?;
        let dir_md = if md.file_type().is_symlink() {
            if !is_allowed_os_symlink(ancestor, &md) {
                return Err(denied());
            }
            fs::metadata(ancestor).map_err(|_| denied())?
        } else {
            md
        };
        if !dir_md.is_dir() || !validate_ancestor_dir_security(dir_md.uid(), dir_md.mode()) {
            return Err(denied());
        }
    }
    Ok(())
}

fn is_allowed_os_symlink(path: &Path, metadata: &fs::Metadata) -> bool {
    if !metadata.file_type().is_symlink() || metadata.uid() != 0 {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        path == Path::new("/var") || path == Path::new("/tmp")
    }
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    {
        path == Path::new("/var/run")
    }
}

fn validate_parent(parent: &Path, euid: u32) -> io::Result<()> {
    let md = fs::symlink_metadata(parent).map_err(|_| denied())?;
    if md.file_type().is_symlink()
        || !md.is_dir()
        || !validate_parent_dir_security(md.uid(), euid, md.mode())
    {
        return Err(denied());
    }
    Ok(())
}

fn bind_staging_socket(
    parent: &Path,
    euid: u32,
) -> io::Result<(UnixListener, PathBuf, (u64, u64))> {
    static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);
    let max_len = sun_path_capacity();
    for _ in 0..8 {
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let staging = parent.join(format!(".cor-{}-{seq}", std::process::id()));
        if staging.as_os_str().len() > max_len {
            return Err(denied());
        }
        match UnixListener::bind(&staging) {
            Ok(listener) => {
                if let Err(err) = fs::set_permissions(&staging, Permissions::from_mode(0o600)) {
                    let _ = fs::remove_file(&staging);
                    return Err(err);
                }
                let Ok(md) = fs::symlink_metadata(&staging) else {
                    let _ = fs::remove_file(&staging);
                    return Err(denied());
                };
                if md.file_type().is_symlink()
                    || !md.file_type().is_socket()
                    || !validate_socket_security(md.uid(), euid, md.mode())
                {
                    let _ = fs::remove_file(&staging);
                    return Err(denied());
                }
                return Ok((listener, staging, (md.dev(), md.ino())));
            }
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "failed to bind Unix capture staging socket",
    ))
}

fn paths_as_cstrings(from: &Path, to: &Path) -> io::Result<(CString, CString)> {
    let to_c = |path: &Path| {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL byte"))
    };
    Ok((to_c(from)?, to_c(to)?))
}

#[cfg(target_os = "macos")]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = paths_as_cstrings(from, to)?;
    // SAFETY: Both pointers are valid NUL-terminated C strings.
    let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = paths_as_cstrings(from, to)?;
    // SAFETY: Valid kernel syscall ABI; both paths are NUL-terminated C strings.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

async fn run(tunnel: Tunnel, listener: UnixListener, policy: PeerPolicy) -> io::Result<()> {
    let (control, pinned) = timeout(HANDSHAKE, accept_control(&listener, policy)).await??;
    run_session(
        tunnel,
        control,
        LEASE_DURATION,
        HEARTBEAT,
        "Unix capture lease expired",
        denied,
        move |transport| async move {
            let handler = Arc::new(ManagedApplicationListener::new(
                transport,
                move |stream: &UnixStream| {
                    let cred = peer_credentials(stream)?;
                    pinned.verify_flow(cred, denied)
                },
            ));
            run_bounded_flows(
                MAX_HANDLERS,
                || accept_authorized_flow(&listener, pinned),
                move |stream| {
                    let handler = Arc::clone(&handler);
                    async move { handler.serve(stream).await }
                },
            )
            .await
        },
    )
    .await
}

async fn accept_stream(listener: &UnixListener) -> io::Result<UnixStream> {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => return Ok(stream),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
}

async fn accept_control(
    listener: &UnixListener,
    policy: PeerPolicy,
) -> io::Result<(UnixStream, PeerCredentials)> {
    let stream = accept_stream(listener).await?;
    let cred = peer_credentials(&stream)?;
    let pinned = policy.verify_control(cred, denied)?;
    Ok((stream, pinned))
}

async fn accept_authorized_flow(
    listener: &UnixListener,
    pinned: PeerCredentials,
) -> io::Result<UnixStream> {
    loop {
        let stream = accept_stream(listener).await?;
        let Ok(cred) = peer_credentials(&stream) else {
            continue;
        };
        if pinned.verify_flow(cred, denied).is_ok() {
            return Ok(stream);
        }
    }
}

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream` owns a valid connected AF_UNIX fd and `cred` is writable
    // for `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::ucred>() {
        return Err(denied());
    }
    let pid = u32::try_from(cred.pid)
        .ok()
        .filter(|pid| *pid != 0)
        .ok_or_else(denied)?;
    Ok(PeerCredentials {
        uid: cred.uid,
        gid: cred.gid,
        pid,
    })
}

#[cfg(target_os = "macos")]
fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    // SAFETY: `xucred` is zero-initialized before `getsockopt` writes into it.
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::xucred>() as libc::socklen_t;
    // SAFETY: `stream` owns a valid connected AF_UNIX fd and `cred` is writable
    // for `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::xucred>()
        || cred.cr_version != libc::XUCRED_VERSION
        || cred.cr_ngroups <= 0
    {
        return Err(denied());
    }

    let mut pid: libc::pid_t = 0;
    let mut pid_len = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `stream` owns a valid connected AF_UNIX fd and `pid` is writable
    // for `pid_len` bytes.
    let pid_rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut pid_len,
        )
    };
    if pid_rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if pid_len as usize != size_of::<libc::pid_t>() {
        return Err(denied());
    }
    let pid = u32::try_from(pid)
        .ok()
        .filter(|pid| *pid != 0)
        .ok_or_else(denied)?;
    Ok(PeerCredentials {
        uid: cred.cr_uid,
        gid: cred.cr_groups[0],
        pid,
    })
}

struct UnixSocketGuard {
    path: Option<PathBuf>,
    ident: (u64, u64),
}

impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let ours = fs::symlink_metadata(&path).is_ok_and(|md| {
                !md.file_type().is_symlink()
                    && md.file_type().is_socket()
                    && (md.dev(), md.ino()) == self.ident
            });
            if ours {
                let _ = fs::remove_file(path);
            }
        }
    }
}

struct GuardCleanup(Arc<Mutex<Option<UnixSocketGuard>>>);

impl Drop for GuardCleanup {
    fn drop(&mut self) {
        let guard = self.0.lock().take();
        drop(guard);
    }
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unauthenticated Unix capture peer",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_bridge::tests::test_tunnel;
    use meow_common::Network;
    use meow_listener::managed_application::write_flow_header;
    use meow_tunnel::managed_application::CapturedFlow;
    use std::os::unix::fs::symlink;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    #[tokio::test]
    async fn unix_capture_start_returns_none_when_unset() {
        let tunnel = test_tunnel();
        assert!(start_with_env(&tunnel, None, None).unwrap().is_none());
    }

    #[tokio::test]
    async fn unix_capture_rejects_unsafe_paths_symlinks_and_permissions() {
        let tunnel = test_tunnel();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            start_with_env(&tunnel, Some(OsStr::new("s.sock")), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        let sock = dir.join("s.sock");
        for mode in [0o755, 0o770, 0o777] {
            fs::set_permissions(&dir, Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                start_with_env(&tunnel, Some(sock.as_os_str()), None)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();

        let link_dir = tmp.path().join("l");
        symlink(&dir, &link_dir).unwrap();
        assert_eq!(
            start_with_env(&tunnel, Some(link_dir.join("s.sock").as_os_str()), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        symlink(tmp.path().join("missing"), &sock).unwrap();
        assert_eq!(
            start_with_env(&tunnel, Some(sock.as_os_str()), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_file(&sock).unwrap();

        fs::write(&sock, b"regular").unwrap();
        assert_eq!(
            start_with_env(&tunnel, Some(sock.as_os_str()), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_file(&sock).unwrap();

        let _existing = UnixListener::bind(&sock).unwrap();
        assert_eq!(
            start_with_env(&tunnel, Some(sock.as_os_str()), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        drop(_existing);
        fs::remove_file(&sock).unwrap();

        for bad_pid in ["0", "abc"] {
            assert_eq!(
                start_with_env(&tunnel, Some(sock.as_os_str()), Some(OsStr::new(bad_pid)))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[tokio::test]
    async fn unix_capture_rejects_wrong_peer_pid_and_cleans_up_socket() {
        let tunnel = test_tunnel();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        let sock = dir.join("s.sock");

        let wrong_pid = (std::process::id() + 1).to_string();
        let bridge = start_with_env(
            &tunnel,
            Some(sock.as_os_str()),
            Some(OsStr::new(&wrong_pid)),
        )
        .unwrap()
        .unwrap();

        let md = fs::symlink_metadata(&sock).unwrap();
        assert_eq!(md.mode() & 0o777, 0o600);

        let mut stream = UnixStream::connect(&sock).await.unwrap();
        let mut cwp = Vec::from(*b"CWP1");
        cwp.extend_from_slice(Uuid::new_v4().as_bytes());
        cwp.push(1);
        let _ = stream.write_all(&cwp).await;
        let mut buf = [0u8; 16];
        let closed = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap();
        assert!(
            matches!(closed, Ok(0))
                || matches!(closed, Err(ref err) if err.kind() == io::ErrorKind::ConnectionReset)
        );

        drop(bridge);
        assert_eq!(
            fs::symlink_metadata(&sock).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[tokio::test]
    async fn unix_capture_authenticates_peer_relays_maf1_tcp_and_revokes_on_control_close() {
        let tunnel = test_tunnel();
        let outbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = outbound.local_addr().unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        let sock = dir.join("s.sock");

        let self_pid = std::process::id().to_string();
        let bridge = start_with_env(&tunnel, Some(sock.as_os_str()), Some(OsStr::new(&self_pid)))
            .unwrap()
            .unwrap();

        let mut control = UnixStream::connect(&sock).await.unwrap();
        let cred = peer_credentials(&control).unwrap();
        assert_eq!(cred.pid, std::process::id());
        // SAFETY: `geteuid` has no preconditions and always succeeds.
        assert_eq!(cred.uid, unsafe { libc::geteuid() });

        let generation = Uuid::new_v4();
        let mut cwp = Vec::from(*b"CWP1");
        cwp.extend_from_slice(generation.as_bytes());
        cwp.push(1);
        control.write_all(&cwp).await.unwrap();

        let mut echoed = [0u8; 16];
        control.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, generation.as_bytes());
        control.write_all(b"ACT1").await.unwrap();
        control.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, generation.as_bytes());

        control.write_u8(1).await.unwrap();
        assert_eq!(control.read_u8().await.unwrap(), 1);

        let outbound_task = tokio::spawn(async move {
            let (mut peer, _) = outbound.accept().await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 73);
            peer.write_u8(99).await.unwrap();
            let mut eof = [0u8; 1];
            let _ = peer.read(&mut eof).await;
        });

        let mut flow = UnixStream::connect(&sock).await.unwrap();
        write_flow_header(
            &mut flow,
            Network::Tcp,
            &CapturedFlow {
                generation,
                source: "127.0.0.1:42001".parse().unwrap(),
                destination,
                image_path: Some("/fixture/app".into()),
            },
        )
        .await
        .unwrap();
        flow.write_u8(73).await.unwrap();
        assert_eq!(flow.read_u8().await.unwrap(), 99);

        drop(control);
        let eof = timeout(Duration::from_secs(2), flow.read(&mut [0u8; 1]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(eof, 0);
        outbound_task.await.unwrap();

        drop(bridge);
        assert_eq!(
            fs::symlink_metadata(&sock).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
