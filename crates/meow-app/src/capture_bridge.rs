//! Shared lifecycle and framing helpers for private desktop application capture bridges.

use meow_tunnel::{managed_application::ManagedApplicationIngress, Tunnel};
use std::{future::Future, io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    task::{AbortHandle, JoinSet},
    time::{sleep_until, timeout, Instant},
};
use uuid::Uuid;

pub(super) const HANDSHAKE: Duration = Duration::from_secs(8);
pub(super) const ACTIVATE: Duration = Duration::from_secs(30);
pub(super) const HEARTBEAT: Duration = Duration::from_secs(5);
pub(super) const LEASE_DURATION: Duration = Duration::from_secs(12 * 60 * 60);
pub(super) const MAX_HANDLERS: usize = 64;

const PREPARE_MAGIC: [u8; 4] = *b"CWP1";
const ACTIVATE_MAGIC: [u8; 4] = *b"ACT1";
const HEARTBEAT_BYTE: u8 = 1;

pub(super) struct ProcessBridge {
    abort: AbortHandle,
    on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl ProcessBridge {
    #[cfg(any(windows, test))]
    pub(super) fn new(abort: AbortHandle) -> Self {
        Self {
            abort,
            on_drop: None,
        }
    }

    #[cfg(any(
        test,
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    ))]
    pub(super) fn with_cleanup(
        abort: AbortHandle,
        cleanup: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self {
            abort,
            on_drop: Some(Box::new(cleanup)),
        }
    }
}

impl Drop for ProcessBridge {
    fn drop(&mut self) {
        self.abort.abort();
        if let Some(cleanup) = self.on_drop.take() {
            cleanup();
        }
    }
}

impl std::fmt::Debug for ProcessBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessBridge")
            .field("abort", &self.abort)
            .finish_non_exhaustive()
    }
}

pub(super) async fn prepare<S>(
    control: &mut S,
    denied: fn() -> io::Error,
) -> io::Result<(Uuid, bool)>
where
    S: AsyncRead + Unpin,
{
    let mut packet = [0u8; 21];
    control.read_exact(&mut packet).await?;
    if packet[..4] != PREPARE_MAGIC || packet[20] > 1 {
        return Err(denied());
    }
    let generation = Uuid::from_slice(&packet[4..20]).map_err(|_| denied())?;
    if generation.is_nil() {
        return Err(denied());
    }
    Ok((generation, packet[20] == 1))
}

pub(super) async fn activate<S>(
    control: &mut S,
    ingress: &mut ManagedApplicationIngress,
    generation: Uuid,
    denied: fn() -> io::Error,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    control.write_all(generation.as_bytes()).await?;
    control.flush().await?;
    let mut activate = [0u8; 4];
    control.read_exact(&mut activate).await?;
    if activate != ACTIVATE_MAGIC {
        return Err(denied());
    }
    ingress.activate()?;
    control.write_all(generation.as_bytes()).await?;
    control.flush().await
}

pub(super) async fn heartbeat<S>(
    mut control: S,
    interval: Duration,
    denied: fn() -> io::Error,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        if timeout(interval, control.read_u8()).await?? != HEARTBEAT_BYTE {
            return Err(denied());
        }
        timeout(interval, async {
            control.write_u8(HEARTBEAT_BYTE).await?;
            control.flush().await
        })
        .await??;
    }
}

pub(super) async fn run_session<C, F, Fut>(
    tunnel: Tunnel,
    mut control: C,
    lease_duration: Duration,
    heartbeat_interval: Duration,
    expired_message: &'static str,
    denied: fn() -> io::Error,
    serve_flows: F,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(meow_tunnel::managed_application::AuthorizedApplicationTransport) -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    let (generation, require_image) = timeout(HANDSHAKE, prepare(&mut control, denied)).await??;
    let expiry = Instant::now() + lease_duration;
    let (mut ingress, transport) =
        ManagedApplicationIngress::prepare(&tunnel, generation, expiry, require_image);
    timeout(
        ACTIVATE,
        activate(&mut control, &mut ingress, generation, denied),
    )
    .await??;

    tokio::select! {
        biased;
        _ = sleep_until(expiry) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            expired_message,
        )),
        result = heartbeat(control, heartbeat_interval, denied) => result,
        result = serve_flows(transport) => result,
    }
}

pub(super) async fn run_bounded_flows<T, Next, NextFut, Handle, HandleFut>(
    max_handlers: usize,
    mut next_flow: Next,
    handle_flow: Handle,
) -> io::Result<()>
where
    Next: FnMut() -> NextFut,
    NextFut: Future<Output = io::Result<T>>,
    Handle: Fn(T) -> HandleFut,
    HandleFut: Future<Output = io::Result<()>> + Send + 'static,
{
    let mut active = JoinSet::new();
    loop {
        tokio::select! {
            joined = active.join_next(), if !active.is_empty() => {
                let _ = joined;
            }
            flow = next_flow(), if active.len() < max_handlers => {
                let flow = flow?;
                active.spawn(handle_flow(flow));
            }
        }
    }
}

#[cfg(any(
    test,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PeerCredentials {
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) pid: u32,
}

#[cfg(any(
    test,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
impl PeerCredentials {
    pub(super) fn verify_flow(self, peer: Self, denied: fn() -> io::Error) -> io::Result<()> {
        if peer == self {
            Ok(())
        } else {
            Err(denied())
        }
    }
}

#[cfg(any(
    test,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
#[derive(Clone, Copy, Debug)]
pub(super) struct PeerPolicy {
    euid: u32,
    expected_pid: Option<u32>,
}

#[cfg(any(
    test,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
impl PeerPolicy {
    pub(super) fn new(euid: u32, expected_pid: Option<u32>) -> Self {
        Self { euid, expected_pid }
    }

    pub(super) fn parse_expected_pid(
        raw: Option<&std::ffi::OsStr>,
        denied: fn() -> io::Error,
    ) -> io::Result<Option<u32>> {
        let Some(raw) = raw else {
            return Ok(None);
        };
        let text = raw.to_str().ok_or_else(denied)?;
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(denied());
        }
        let pid = text.parse::<u32>().map_err(|_| denied())?;
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(denied());
        }
        Ok(Some(pid))
    }

    pub(super) fn verify_control(
        self,
        peer: PeerCredentials,
        denied: fn() -> io::Error,
    ) -> io::Result<PeerCredentials> {
        if peer.pid == 0
            || (peer.uid != 0 && peer.uid != self.euid)
            || self
                .expected_pid
                .is_some_and(|expected| expected != peer.pid)
        {
            return Err(denied());
        }
        Ok(peer)
    }
}

#[cfg(any(
    test,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub(super) fn validate_unix_socket_path_syntax(raw: &[u8], max_len: usize) -> bool {
    if raw.is_empty()
        || raw.len() > max_len
        || !raw.starts_with(b"/")
        || raw.ends_with(b"/")
        || raw.iter().any(|&byte| byte < 0x20 || byte == 0x7f)
    {
        return false;
    }
    let mut segments = 0usize;
    for segment in raw[1..].split(|&byte| byte == b'/') {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return false;
        }
        segments += 1;
    }
    // Require at least two components (e.g. `/run/cap.sock`) so the parent is
    // never `/`.
    segments >= 2
}

#[cfg(any(
    test,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub(super) fn validate_parent_dir_security(dir_uid: u32, euid: u32, mode: u32) -> bool {
    dir_uid == euid && (mode & 0o077) == 0 && (mode & 0o4000) == 0 && (mode & 0o700) == 0o700
}

#[cfg(any(
    test,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub(super) fn validate_ancestor_dir_security(dir_uid: u32, mode: u32) -> bool {
    (mode & 0o002) == 0 || (dir_uid == 0 && (mode & 0o1000) != 0)
}

#[cfg(any(
    test,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub(super) fn validate_socket_security(sock_uid: u32, euid: u32, mode: u32) -> bool {
    sock_uid == euid && (mode & 0o7777) == 0o600
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use meow_common::{DnsMode, Network};
    use meow_dns::Resolver;
    use meow_listener::managed_application::{write_flow_header, ManagedApplicationListener};
    use meow_trie::DomainTrie;
    use meow_tunnel::{managed_application::CapturedFlow, ProcessLookupMode};
    use std::ffi::OsStr;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::io::duplex;
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::Notify;

    fn test_denied() -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, "denied by test fixture")
    }

    pub(crate) fn test_tunnel() -> Tunnel {
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let raw = meow_config::parse_raw_yaml(
            r#"
find-process-mode: off
local-application-rules:
  - 'AND,((IN-TYPE,MANAGED-APPLICATION),(PROCESS-PATH-REGEX,(?-i:\A/fixture/app\z))),DIRECT'
rules:
  - MATCH,REJECT
"#,
        )
        .unwrap();
        let rebuilt = meow_config::rebuild_from_raw(&raw).unwrap();
        tunnel.update_routing_with_local_applications(
            rebuilt.proxies,
            rebuilt.rules,
            rebuilt.sub_rules,
            rebuilt.dialer_registry,
            rebuilt.local_application_rules,
        );
        tunnel.set_process_lookup_mode(ProcessLookupMode::Off);
        tunnel
    }

    #[tokio::test]
    async fn prepare_accepts_valid_cwp1_and_rejects_invalid_packets() {
        let generation = Uuid::new_v4();
        for require_image in [false, true] {
            let (mut host, mut client) = duplex(64);
            let mut packet = Vec::from(PREPARE_MAGIC);
            packet.extend_from_slice(generation.as_bytes());
            packet.push(u8::from(require_image));
            host.write_all(&packet).await.unwrap();
            assert_eq!(
                prepare(&mut client, test_denied).await.unwrap(),
                (generation, require_image)
            );
        }

        let mut bad_magic = Vec::from(*b"CWP2");
        bad_magic.extend_from_slice(generation.as_bytes());
        bad_magic.push(0);

        let mut nil_uuid = Vec::from(PREPARE_MAGIC);
        nil_uuid.extend_from_slice(Uuid::nil().as_bytes());
        nil_uuid.push(0);

        let mut bad_flag = Vec::from(PREPARE_MAGIC);
        bad_flag.extend_from_slice(generation.as_bytes());
        bad_flag.push(2);

        for invalid in [bad_magic, nil_uuid, bad_flag] {
            let (mut host, mut client) = duplex(64);
            host.write_all(&invalid).await.unwrap();
            assert_eq!(
                prepare(&mut client, test_denied).await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }

        let (mut host, mut client) = duplex(64);
        host.write_all(b"CWP1").await.unwrap();
        drop(host);
        assert_eq!(
            prepare(&mut client, test_denied).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn activate_handshake_completes_and_rejects_bad_magic() {
        let tunnel = test_tunnel();
        let generation = Uuid::new_v4();
        let (mut ingress, transport) = ManagedApplicationIngress::prepare(
            &tunnel,
            generation,
            Instant::now() + Duration::from_secs(30),
            true,
        );
        let (mut host, mut client) = duplex(64);
        let peer_task = tokio::spawn(async move {
            let mut echoed = [0u8; 16];
            host.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, generation.as_bytes());
            host.write_all(&ACTIVATE_MAGIC).await.unwrap();
            host.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, generation.as_bytes());
        });
        activate(&mut client, &mut ingress, generation, test_denied)
            .await
            .unwrap();
        peer_task.await.unwrap();
        assert!(transport.is_live());

        let (mut bad_ingress, _) = ManagedApplicationIngress::prepare(
            &tunnel,
            Uuid::new_v4(),
            Instant::now() + Duration::from_secs(30),
            true,
        );
        let (mut host, mut client) = duplex(64);
        let bad_peer = tokio::spawn(async move {
            let mut echoed = [0u8; 16];
            host.read_exact(&mut echoed).await.unwrap();
            host.write_all(b"ACT9").await.unwrap();
        });
        let err = activate(&mut client, &mut bad_ingress, generation, test_denied)
            .await
            .unwrap_err();
        bad_peer.await.unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_replies_and_rejects_invalid_byte_or_timeout() {
        let (mut host, client) = duplex(64);
        let task = tokio::spawn(heartbeat(client, Duration::from_secs(5), test_denied));
        host.write_u8(HEARTBEAT_BYTE).await.unwrap();
        assert_eq!(host.read_u8().await.unwrap(), HEARTBEAT_BYTE);
        host.write_u8(2).await.unwrap();
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        let (_host, client) = duplex(64);
        let task = tokio::spawn(heartbeat(client, Duration::from_secs(5), test_denied));
        tokio::time::advance(Duration::from_secs(6)).await;
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    async fn recv_or_broken_pipe<T>(
        rx: &tokio::sync::Mutex<tokio::sync::mpsc::Receiver<T>>,
    ) -> io::Result<T> {
        rx.lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    #[tokio::test]
    async fn session_relays_maf1_tcp_and_udp_and_revokes_on_control_eof() {
        let tunnel = test_tunnel();
        let tcp_outbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_dst = tcp_outbound.local_addr().unwrap();
        let udp_outbound = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_dst = udp_outbound.local_addr().unwrap();

        let (mut host_ctrl, core_ctrl) = duplex(256);
        let (flow_tx, flow_rx) = tokio::sync::mpsc::channel(4);
        let flow_rx = tokio::sync::Mutex::new(flow_rx);

        let session_tunnel = tunnel.clone();
        let session_task = tokio::spawn(async move {
            run_session(
                session_tunnel,
                core_ctrl,
                Duration::from_secs(30),
                Duration::from_secs(5),
                "test capture lease expired",
                test_denied,
                move |transport| async move {
                    let listener = Arc::new(ManagedApplicationListener::new(
                        transport,
                        |_: &tokio::io::DuplexStream| Ok(()),
                    ));
                    run_bounded_flows(
                        MAX_HANDLERS,
                        || recv_or_broken_pipe(&flow_rx),
                        move |stream| {
                            let listener = Arc::clone(&listener);
                            async move { listener.serve(stream).await }
                        },
                    )
                    .await
                },
            )
            .await
        });

        let generation = Uuid::new_v4();
        let mut cwp = Vec::from(PREPARE_MAGIC);
        cwp.extend_from_slice(generation.as_bytes());
        cwp.push(1);
        host_ctrl.write_all(&cwp).await.unwrap();

        let mut ack = [0u8; 16];
        host_ctrl.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, generation.as_bytes());
        host_ctrl.write_all(&ACTIVATE_MAGIC).await.unwrap();
        host_ctrl.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, generation.as_bytes());

        host_ctrl.write_u8(HEARTBEAT_BYTE).await.unwrap();
        assert_eq!(host_ctrl.read_u8().await.unwrap(), HEARTBEAT_BYTE);

        let tcp_task = tokio::spawn(async move {
            let (mut peer, _) = tcp_outbound.accept().await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 42);
            peer.write_u8(84).await.unwrap();
            let mut eof = [0u8; 1];
            let _ = peer.read(&mut eof).await;
        });
        let (mut tcp_client, tcp_server) = duplex(1024);
        flow_tx.send(tcp_server).await.unwrap();
        write_flow_header(
            &mut tcp_client,
            Network::Tcp,
            &CapturedFlow {
                generation,
                source: "127.0.0.1:41001".parse().unwrap(),
                destination: tcp_dst,
                image_path: Some("/fixture/app".into()),
            },
        )
        .await
        .unwrap();
        tcp_client.write_u8(42).await.unwrap();
        assert_eq!(tcp_client.read_u8().await.unwrap(), 84);

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let (len, peer) = udp_outbound.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], b"hi");
            udp_outbound.send_to(b"ok", peer).await.unwrap();
        });
        let (mut udp_client, udp_server) = duplex(1024);
        flow_tx.send(udp_server).await.unwrap();
        write_flow_header(
            &mut udp_client,
            Network::Udp,
            &CapturedFlow {
                generation,
                source: "127.0.0.1:41002".parse().unwrap(),
                destination: udp_dst,
                image_path: Some("/fixture/app".into()),
            },
        )
        .await
        .unwrap();
        udp_client.write_u16(2).await.unwrap();
        udp_client.write_all(b"hi").await.unwrap();
        assert_eq!(udp_client.read_u16().await.unwrap(), 2);
        let mut udp_reply = [0u8; 2];
        udp_client.read_exact(&mut udp_reply).await.unwrap();
        assert_eq!(&udp_reply, b"ok");
        udp_task.await.unwrap();
        drop(udp_client);

        drop(host_ctrl);
        let session_err = session_task.await.unwrap().unwrap_err();
        assert_eq!(session_err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(tcp_client.read(&mut [0u8; 1]).await.unwrap(), 0);
        tcp_task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn session_expires_and_revokes_at_lease_deadline() {
        let tunnel = test_tunnel();
        let (mut host_ctrl, core_ctrl) = duplex(128);
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let session = tokio::spawn(run_session(
            tunnel,
            core_ctrl,
            Duration::from_secs(10),
            Duration::from_secs(60),
            "test lease expired",
            test_denied,
            move |transport| async move {
                tokio::spawn(async move {
                    transport.closed().await;
                    let _ = closed_tx.send(());
                });
                std::future::pending().await
            },
        ));

        let generation = Uuid::new_v4();
        let mut cwp = Vec::from(PREPARE_MAGIC);
        cwp.extend_from_slice(generation.as_bytes());
        cwp.push(0);
        host_ctrl.write_all(&cwp).await.unwrap();
        let mut ack = [0u8; 16];
        host_ctrl.read_exact(&mut ack).await.unwrap();
        host_ctrl.write_all(&ACTIVATE_MAGIC).await.unwrap();
        host_ctrl.read_exact(&mut ack).await.unwrap();

        tokio::time::advance(Duration::from_secs(11)).await;
        let err = session.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        closed_rx.await.unwrap();
        assert_eq!(host_ctrl.read(&mut [0u8; 1]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn bounded_flows_caps_concurrent_handlers_and_reaps_completed() {
        let (tx, rx) = tokio::sync::mpsc::channel::<Arc<Notify>>(8);
        let rx = tokio::sync::Mutex::new(rx);
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let current = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let total_started = Arc::new(AtomicUsize::new(0));

        let current_ref = Arc::clone(&current);
        let max_ref = Arc::clone(&max_seen);
        let total_ref = Arc::clone(&total_started);
        let runner = tokio::spawn(async move {
            run_bounded_flows(
                2,
                || recv_or_broken_pipe(&rx),
                move |gate: Arc<Notify>| {
                    let current = Arc::clone(&current_ref);
                    let max_seen = Arc::clone(&max_ref);
                    let total_started = Arc::clone(&total_ref);
                    let started_tx = started_tx.clone();
                    async move {
                        let active = current.fetch_add(1, Ordering::SeqCst) + 1;
                        max_seen.fetch_max(active, Ordering::SeqCst);
                        let index = total_started.fetch_add(1, Ordering::SeqCst) + 1;
                        let _ = started_tx.send(index);
                        gate.notified().await;
                        current.fetch_sub(1, Ordering::SeqCst);
                        Ok(())
                    }
                },
            )
            .await
        });

        let g1 = Arc::new(Notify::new());
        let g2 = Arc::new(Notify::new());
        let g3 = Arc::new(Notify::new());
        tx.send(Arc::clone(&g1)).await.unwrap();
        tx.send(Arc::clone(&g2)).await.unwrap();
        assert_eq!(started_rx.recv().await, Some(1));
        assert_eq!(started_rx.recv().await, Some(2));
        assert_eq!(current.load(Ordering::SeqCst), 2);
        assert_eq!(total_started.load(Ordering::SeqCst), 2);

        tx.send(Arc::clone(&g3)).await.unwrap();
        assert!(timeout(Duration::from_millis(50), started_rx.recv())
            .await
            .is_err());
        assert_eq!(total_started.load(Ordering::SeqCst), 2);
        assert_eq!(max_seen.load(Ordering::SeqCst), 2);

        g1.notify_one();
        assert_eq!(started_rx.recv().await, Some(3));
        assert_eq!(total_started.load(Ordering::SeqCst), 3);
        assert_eq!(max_seen.load(Ordering::SeqCst), 2);

        g2.notify_one();
        g3.notify_one();
        drop(tx);
        let _ = runner.await.unwrap();
        assert_eq!(current.load(Ordering::SeqCst), 0);
        assert_eq!(max_seen.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn process_bridge_drop_aborts_task_and_runs_cleanup() {
        use std::sync::atomic::AtomicBool;

        let task1 = tokio::spawn(std::future::pending::<()>());
        let bridge1 = ProcessBridge::new(task1.abort_handle());
        drop(bridge1);
        assert!(task1.await.unwrap_err().is_cancelled());

        let cleaned = Arc::new(AtomicBool::new(false));
        let cleaned_ref = Arc::clone(&cleaned);
        let task2 = tokio::spawn(std::future::pending::<()>());
        let bridge2 = ProcessBridge::with_cleanup(task2.abort_handle(), move || {
            cleaned_ref.store(true, Ordering::SeqCst);
        });
        drop(bridge2);
        assert!(cleaned.load(Ordering::SeqCst));
        assert!(task2.await.unwrap_err().is_cancelled());
    }

    #[test]
    fn unix_peer_policy_enforces_uid_and_pid_pinning() {
        assert_eq!(
            PeerPolicy::parse_expected_pid(None, test_denied).unwrap(),
            None
        );
        assert_eq!(
            PeerPolicy::parse_expected_pid(Some(OsStr::new("4242")), test_denied).unwrap(),
            Some(4242)
        );
        for bad in ["", "0", "-1", "+42", "42abc", "99999999999999"] {
            assert_eq!(
                PeerPolicy::parse_expected_pid(Some(OsStr::new(bad)), test_denied)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "expected {bad:?} to be rejected"
            );
        }

        let policy = PeerPolicy::new(1000, Some(4242));
        let owner = PeerCredentials {
            uid: 1000,
            gid: 1000,
            pid: 4242,
        };
        assert_eq!(policy.verify_control(owner, test_denied).unwrap(), owner);

        let root_pinned = PeerCredentials {
            uid: 0,
            gid: 0,
            pid: 4242,
        };
        assert_eq!(
            policy.verify_control(root_pinned, test_denied).unwrap(),
            root_pinned
        );

        let wrong_uid = PeerCredentials {
            uid: 1001,
            gid: 1001,
            pid: 4242,
        };
        assert_eq!(
            policy
                .verify_control(wrong_uid, test_denied)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        let wrong_pid = PeerCredentials {
            uid: 1000,
            gid: 1000,
            pid: 4243,
        };
        assert_eq!(
            policy
                .verify_control(wrong_pid, test_denied)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        let zero_pid = PeerCredentials {
            uid: 0,
            gid: 0,
            pid: 0,
        };
        assert_eq!(
            PeerPolicy::new(1000, None)
                .verify_control(zero_pid, test_denied)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        assert!(owner.verify_flow(owner, test_denied).is_ok());
        assert_eq!(
            owner
                .verify_flow(
                    PeerCredentials {
                        uid: 1000,
                        gid: 1000,
                        pid: 4243,
                    },
                    test_denied,
                )
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            owner
                .verify_flow(root_pinned, test_denied)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn unix_path_and_permission_policy_rejects_unsafe_paths_and_modes() {
        assert!(validate_unix_socket_path_syntax(
            b"/run/clash-of-rust/capture.sock",
            107
        ));
        for bad in [
            b"".as_slice(),
            b"relative.sock",
            b"/capture.sock",
            b"/run/clash/",
            b"/run//capture.sock",
            b"/run/./capture.sock",
            b"/run/../capture.sock",
            b"/run/cap\0.sock",
            b"/run/cap\n.sock",
        ] {
            assert!(
                !validate_unix_socket_path_syntax(bad, 107),
                "expected invalid path {bad:?}"
            );
        }
        assert!(!validate_unix_socket_path_syntax(b"/run/dir/sock", 5));

        assert!(validate_parent_dir_security(1000, 1000, 0o40700));
        assert!(!validate_parent_dir_security(0, 1000, 0o40700));
        assert!(!validate_parent_dir_security(1000, 1000, 0o40750));
        assert!(!validate_parent_dir_security(1000, 1000, 0o40777));
        assert!(!validate_parent_dir_security(1000, 1000, 0o44700));
        assert!(!validate_parent_dir_security(1000, 1000, 0o40500));

        assert!(validate_ancestor_dir_security(0, 0o40755));
        assert!(validate_ancestor_dir_security(0, 0o41777));
        assert!(!validate_ancestor_dir_security(0, 0o40777));
        assert!(!validate_ancestor_dir_security(1000, 0o41777));

        assert!(validate_socket_security(1000, 1000, 0o140600));
        assert!(!validate_socket_security(0, 1000, 0o140600));
        assert!(!validate_socket_security(1000, 1000, 0o140660));
        assert!(!validate_socket_security(1000, 1000, 0o140666));
    }
}
