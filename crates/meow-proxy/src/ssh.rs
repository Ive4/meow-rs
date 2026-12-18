//! SSH permission-checked TCP forwarding through direct-tcpip channels.

use crate::dialer::TcpDialer;
use meow_common::{
    AdapterType, MeowError, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result,
};
use russh::client::{self, AuthResult};
use russh::keys::{
    decode_secret_key, key::ALL_KEY_TYPES, Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKey,
    PublicKeyOrCertificate,
};
use russh::{ChannelStream, MethodKind};
use std::borrow::Cow;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{watch, Mutex};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
type Session = client::Handle<HostKeys>;

struct SessionCache {
    generation: u64,
    session: Option<Arc<Session>>,
}

pub struct SshOptions {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub private_key_passphrase: Option<String>,
    pub host_keys: Vec<String>,
    pub host_key_algorithms: Vec<String>,
}

pub struct SshAdapter {
    name: String,
    addr: String,
    server: String,
    port: u16,
    username: String,
    password: Option<String>,
    private_key: Option<Arc<PrivateKey>>,
    host_keys: HostKeys,
    config: Arc<client::Config>,
    dialer: Arc<dyn TcpDialer>,
    dial_lock: Mutex<()>,
    session: parking_lot::Mutex<SessionCache>,
    generation_tx: watch::Sender<u64>,
    #[cfg(test)]
    pre_cache_hook: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    health: ProxyHealth,
}

impl SshAdapter {
    pub fn new(options: SshOptions, dialer: Arc<dyn TcpDialer>) -> Result<Self> {
        let private_key = options
            .private_key
            .as_deref()
            .map(|pem| {
                decode_secret_key(pem, options.private_key_passphrase.as_deref())
                    .map(Arc::new)
                    .map_err(|_| {
                        proxy_error("private-key could not be loaded with the given passphrase")
                    })
            })
            .transpose()?;
        let host_keys = options
            .host_keys
            .iter()
            .map(|key| {
                PublicKey::from_openssh(key.trim())
                    .map_err(|_| proxy_error("host-key entries must be OpenSSH public keys"))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut config = client::Config::default();
        if !options.host_key_algorithms.is_empty() {
            let algorithms = options
                .host_key_algorithms
                .iter()
                .map(|name| {
                    Algorithm::new(name)
                        .ok()
                        .filter(|algorithm| ALL_KEY_TYPES.contains(algorithm))
                        .ok_or_else(|| {
                            proxy_error("invalid or unavailable host-key-algorithms entry")
                        })
                })
                .collect::<Result<Vec<_>>>()?;
            config.preferred.key = Cow::Owned(algorithms);
        }
        if host_keys.is_empty() {
            tracing::warn!(proxy = %options.name, "SSH host key is not pinned");
        }

        let addr = match meow_common::metadata_ip_literal(&options.server) {
            Some(ip) => SocketAddr::new(ip, options.port).to_string(),
            None => format!("{}:{}", options.server, options.port),
        };
        let (generation_tx, _) = watch::channel(0);
        Ok(Self {
            name: options.name,
            addr,
            server: options.server,
            port: options.port,
            username: options.username,
            password: options.password,
            private_key,
            host_keys: HostKeys(host_keys.into()),
            config: Arc::new(config),
            dialer,
            dial_lock: Mutex::new(()),
            session: parking_lot::Mutex::new(SessionCache {
                generation: 0,
                session: None,
            }),
            generation_tx,
            #[cfg(test)]
            pre_cache_hook: parking_lot::Mutex::new(None),
            health: ProxyHealth::default(),
        })
    }

    async fn session(&self, internal: bool) -> Result<(Arc<Session>, u64, watch::Receiver<u64>)> {
        let (entry_gen, mut gen_rx) = {
            let state = self.session.lock();
            if let Some(session) = state
                .session
                .as_ref()
                .filter(|session| !session.is_closed())
            {
                return Ok((
                    Arc::clone(session),
                    state.generation,
                    self.generation_tx.subscribe(),
                ));
            }
            (state.generation, self.generation_tx.subscribe())
        };

        let _dial_guard = tokio::select! {
            biased;
            _ = gen_rx.changed() => return Err(proxy_error("sessions reset during dial")),
            guard = self.dial_lock.lock() => guard,
        };

        {
            let mut state = self.session.lock();
            if state.generation != entry_gen {
                return Err(proxy_error("sessions reset during dial"));
            }
            if let Some(session) = state
                .session
                .as_ref()
                .filter(|session| !session.is_closed())
            {
                return Ok((
                    Arc::clone(session),
                    state.generation,
                    self.generation_tx.subscribe(),
                ));
            }
            state.session = None;
        }

        let session = tokio::select! {
            biased;
            _ = gen_rx.changed() => return Err(proxy_error("sessions reset during dial")),
            res = async {
                let stream = self.dialer.dial(&self.server, self.port, internal).await?;
                let mut session =
                    client::connect_stream(Arc::clone(&self.config), stream, self.host_keys.clone())
                        .await
                        .map_err(|error| proxy_error(format_args!("handshake failed: {error}")))?;
                self.authenticate(&mut session).await?;
                Ok::<_, MeowError>(Arc::new(session))
            } => res?,
        };

        #[cfg(test)]
        if let Some(hook) = self.pre_cache_hook.lock().take() {
            hook();
        }

        let mut state = self.session.lock();
        if state.generation != entry_gen {
            return Err(proxy_error("sessions reset during dial"));
        }
        state.session = Some(Arc::clone(&session));
        Ok((session, entry_gen, gen_rx))
    }

    async fn authenticate(&self, session: &mut Session) -> Result<()> {
        let user = self.username.as_str();
        let mut result = session.authenticate_none(user).await.map_err(proxy_error)?;
        if let Some(key) = self
            .private_key
            .as_ref()
            .filter(|_| permits(&result, MethodKind::PublicKey))
        {
            let hash = if key.algorithm().is_rsa() {
                session
                    .best_supported_rsa_hash()
                    .await
                    .map_err(proxy_error)?
                    .flatten()
            } else {
                None
            };
            result = session
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::clone(key), hash))
                .await
                .map_err(proxy_error)?;
        }
        if let Some(password) = self
            .password
            .as_deref()
            .filter(|_| permits(&result, MethodKind::Password))
        {
            result = session
                .authenticate_password(user, password)
                .await
                .map_err(proxy_error)?;
        }
        if result.success() {
            Ok(())
        } else {
            Err(proxy_error("authentication rejected"))
        }
    }
}

fn permits(result: &AuthResult, method: MethodKind) -> bool {
    match result {
        AuthResult::Failure {
            remaining_methods, ..
        } => remaining_methods.contains(&method),
        AuthResult::Success => false,
    }
}

#[derive(Clone)]
struct HostKeys(Arc<[PublicKey]>);

impl client::Handler for HostKeys {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        received: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        match received {
            _ if self.0.is_empty() => Ok(true),
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                Ok(self.0.iter().any(|pin| pin.key_data() == key.key_data()))
            }
            PublicKeyOrCertificate::Certificate(_) => Ok(false),
        }
    }
}

#[async_trait::async_trait]
impl ProxyAdapter for SshAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Ssh
    }

    fn addr(&self) -> &str {
        &self.addr
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }

    fn support_udp(&self) -> bool {
        false
    }

    async fn dial_udp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        Err(MeowError::NotSupported(
            "ssh: UDP forwarding is unavailable".into(),
        ))
    }

    /// Drop any cached SSH session and advance the generation so in-flight
    /// dials abort and never cache a pre-reset session (issue #695).
    fn reset_sessions(&self) {
        let stale = {
            let mut state = self.session.lock();
            state.generation = state.generation.wrapping_add(1);
            self.generation_tx.send_replace(state.generation);
            state.session.take()
        };
        drop(stale);
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let host = if metadata.host.is_empty() {
            metadata
                .dst_ip
                .ok_or_else(|| proxy_error("missing TCP destination"))?
                .to_string()
        } else {
            metadata.host.to_string()
        };
        if metadata.dst_port == 0 {
            return Err(proxy_error("missing TCP destination port"));
        }
        let conn = tokio::time::timeout(REQUEST_TIMEOUT, async {
            let (session, entry_gen, mut gen_rx) = self.session(metadata.is_internal()).await?;
            let channel = tokio::select! {
                biased;
                _ = gen_rx.changed() => return Err(proxy_error("sessions reset during dial")),
                res = session.channel_open_direct_tcpip(
                    host,
                    u32::from(metadata.dst_port),
                    "0.0.0.0",
                    0,
                ) => res.map_err(|error| proxy_error(format_args!("direct-tcpip failed: {error}")))?,
            };
            if self.session.lock().generation != entry_gen {
                return Err(proxy_error("sessions reset during dial"));
            }
            Ok::<_, MeowError>(SshConn {
                stream: parking_lot::Mutex::new(channel.into_stream()),
                _session: session,
            })
        })
        .await
        .map_err(|_| proxy_error("connection timed out"))??;
        Ok(Box::new(conn))
    }
}

struct SshConn {
    // Polling already has exclusive access. The mutex makes the channel
    // usable behind ProxyConn's shared-reference contract.
    stream: parking_lot::Mutex<ChannelStream<client::Msg>>,
    _session: Arc<Session>,
}

impl ProxyConn for SshConn {}

impl AsyncRead for SshConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.stream.get_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_shutdown(cx)
    }
}

fn proxy_error(error: impl std::fmt::Display) -> MeowError {
    MeowError::Proxy(format!("ssh: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use meow_common::Network;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::server::{self, Auth, Msg};
    use russh::Channel;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{oneshot, Notify};

    struct ParkGate {
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    }

    #[derive(Clone, Default)]
    struct ServerControl {
        channel_gate: Arc<parking_lot::Mutex<Option<ParkGate>>>,
        closed_sessions: Arc<AtomicUsize>,
        closed_notify: Arc<Notify>,
    }

    impl ServerControl {
        fn arm_channel_open_gate(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
            let (entered_tx, entered_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            *self.channel_gate.lock() = Some(ParkGate {
                entered: entered_tx,
                release: release_rx,
            });
            (entered_rx, release_tx)
        }
    }

    struct TestSshHandler {
        control: ServerControl,
    }

    impl server::Handler for TestSshHandler {
        type Error = russh::Error;

        async fn auth_none(&mut self, _user: &str) -> std::result::Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<Msg>,
            _host_to_connect: &str,
            _port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> std::result::Result<(), Self::Error> {
            let gate = self.control.channel_gate.lock().take();
            if let Some(gate) = gate {
                let _ = gate.entered.send(());
                let _ = gate.release.await;
            }
            reply.accept().await;
            tokio::spawn(async move {
                let mut stream = channel.into_stream();
                let (mut r, mut w) = tokio::io::split(&mut stream);
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
            Ok(())
        }
    }

    struct MockSshDialer {
        server_config: Arc<server::Config>,
        control: ServerControl,
        dials: AtomicUsize,
        dial_gates: parking_lot::Mutex<VecDeque<ParkGate>>,
    }

    impl MockSshDialer {
        fn new(control: ServerControl) -> Arc<Self> {
            let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&[7u8; 32]));
            let server_config = Arc::new(server::Config {
                auth_rejection_time: Duration::ZERO,
                keys: vec![host_key],
                ..Default::default()
            });
            Arc::new(Self {
                server_config,
                control,
                dials: AtomicUsize::new(0),
                dial_gates: parking_lot::Mutex::new(VecDeque::new()),
            })
        }

        fn push_dial_gate(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
            let (entered_tx, entered_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            self.dial_gates.lock().push_back(ParkGate {
                entered: entered_tx,
                release: release_rx,
            });
            (entered_rx, release_tx)
        }

        fn dial_count(&self) -> usize {
            self.dials.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl TcpDialer for MockSshDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> io::Result<Box<dyn meow_transport::Stream>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            let gate = self.dial_gates.lock().pop_front();
            if let Some(gate) = gate {
                let _ = gate.entered.send(());
                let _ = gate.release.await;
            }
            let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
            let config = Arc::clone(&self.server_config);
            let control = self.control.clone();
            tokio::spawn(async move {
                let handler = TestSshHandler {
                    control: control.clone(),
                };
                if let Ok(running) = server::run_stream(config, server_stream, handler).await {
                    let _ = running.await;
                }
                control.closed_sessions.fetch_add(1, Ordering::SeqCst);
                control.closed_notify.notify_waiters();
            });
            Ok(Box::new(client_stream))
        }
    }

    fn test_adapter(dialer: Arc<MockSshDialer>) -> SshAdapter {
        SshAdapter::new(
            SshOptions {
                name: "ssh-test".into(),
                server: "127.0.0.1".into(),
                port: 22,
                username: "tester".into(),
                password: None,
                private_key: None,
                private_key_passphrase: None,
                host_keys: Vec::new(),
                host_key_algorithms: Vec::new(),
            },
            dialer,
        )
        .unwrap()
    }

    fn test_metadata() -> Metadata {
        Metadata {
            network: Network::Tcp,
            host: "target.example".into(),
            dst_port: 80,
            ..Default::default()
        }
    }

    async fn assert_echo(conn: &mut Box<dyn ProxyConn>, payload: &[u8]) {
        conn.write_all(payload).await.unwrap();
        let mut buf = vec![0u8; payload.len()];
        conn.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, payload);
    }

    #[tokio::test]
    async fn reset_sessions_drops_cached_session_and_redials() {
        let control = ServerControl::default();
        let dialer = MockSshDialer::new(control.clone());
        let adapter = test_adapter(Arc::clone(&dialer));
        let meta = test_metadata();

        let mut c1 = adapter.dial_tcp(&meta).await.unwrap();
        assert_echo(&mut c1, b"first").await;
        let mut c2 = adapter.dial_tcp(&meta).await.unwrap();
        assert_echo(&mut c2, b"second").await;
        assert_eq!(
            dialer.dial_count(),
            1,
            "second dial must reuse cached session"
        );
        assert!(adapter.session.lock().session.is_some());

        drop(c1);
        drop(c2);

        let closed = control.closed_notify.notified();
        tokio::pin!(closed);
        closed.as_mut().enable();
        adapter.reset_sessions();
        assert!(
            adapter.session.lock().session.is_none(),
            "reset_sessions must clear cached session synchronously"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while control.closed_sessions.load(Ordering::SeqCst) == 0 {
                closed.as_mut().await;
                closed.set(control.closed_notify.notified());
                closed.as_mut().enable();
            }
        })
        .await
        .expect("old SSH session must close after reset_sessions drops the cache");

        let mut c3 = adapter.dial_tcp(&meta).await.unwrap();
        assert_echo(&mut c3, b"after-reset").await;
        assert_eq!(
            dialer.dial_count(),
            2,
            "post-reset dial must establish a new SSH session"
        );
    }

    #[tokio::test]
    async fn reset_sessions_mid_dial_aborts_and_never_caches_stale_session() {
        let control = ServerControl::default();
        let dialer = MockSshDialer::new(control.clone());
        let adapter = Arc::new(test_adapter(Arc::clone(&dialer)));
        let meta = test_metadata();

        // Phase 1: reset lands while dial #1 is blocked inside TcpDialer::dial.
        let (entered, release_stale_dial) = dialer.push_dial_gate();
        let first_dial = {
            let adapter = Arc::clone(&adapter);
            let meta = meta.clone();
            tokio::spawn(async move { adapter.dial_tcp(&meta).await })
        };
        tokio::time::timeout(Duration::from_secs(2), entered)
            .await
            .expect("dial #1 must enter TcpDialer::dial")
            .unwrap();

        adapter.reset_sessions();
        let first_err = tokio::time::timeout(Duration::from_secs(2), first_dial)
            .await
            .expect("reset_sessions must unblock mid-dial caller immediately")
            .unwrap()
            .err()
            .expect("mid-dial reset must fail dial #1");
        assert!(first_err.to_string().contains("reset"), "{first_err}");
        assert!(adapter.session.lock().session.is_none());

        // A post-reset dial immediately proceeds without waiting for dial #1's old transport.
        let mut second_conn = tokio::time::timeout(Duration::from_secs(2), adapter.dial_tcp(&meta))
            .await
            .expect("post-reset dial must not block behind cancelled dial")
            .unwrap();
        assert_echo(&mut second_conn, b"post-reset").await;
        assert_eq!(dialer.dial_count(), 2);
        drop(release_stale_dial);
        drop(second_conn);

        // Phase 2: reset lands right after handshake/auth, immediately before storing session.
        adapter.reset_sessions();
        let (hook_entered_tx, hook_entered_rx) = oneshot::channel();
        let hook_adapter = Arc::clone(&adapter);
        *adapter.pre_cache_hook.lock() = Some(Box::new(move || {
            let _ = hook_entered_tx.send(());
            hook_adapter.reset_sessions();
        }));
        let err = tokio::time::timeout(Duration::from_secs(2), adapter.dial_tcp(&meta))
            .await
            .expect("pre-cache reset race must resolve")
            .err()
            .expect("pre-cache reset must reject stale session");
        hook_entered_rx.await.unwrap();
        assert!(err.to_string().contains("reset"), "{err}");
        assert!(
            adapter.session.lock().session.is_none(),
            "stale pre-reset session must never be cached"
        );

        let mut fresh = adapter.dial_tcp(&meta).await.unwrap();
        assert_echo(&mut fresh, b"fresh").await;
        assert_eq!(dialer.dial_count(), 4);
    }

    #[tokio::test]
    async fn reset_sessions_during_channel_open_aborts_stale_conn() {
        let control = ServerControl::default();
        let dialer = MockSshDialer::new(control.clone());
        let adapter = Arc::new(test_adapter(Arc::clone(&dialer)));
        let meta = test_metadata();

        // Warm the session cache first.
        let warmup = adapter.dial_tcp(&meta).await.unwrap();
        drop(warmup);
        assert_eq!(dialer.dial_count(), 1);

        // Next channel open stalls on the server while reset_sessions runs.
        let (entered, _release_channel) = control.arm_channel_open_gate();
        let blocked_dial = {
            let adapter = Arc::clone(&adapter);
            let meta = meta.clone();
            tokio::spawn(async move { adapter.dial_tcp(&meta).await })
        };
        tokio::time::timeout(Duration::from_secs(2), entered)
            .await
            .expect("channel open must reach server handler")
            .unwrap();

        adapter.reset_sessions();
        let err = tokio::time::timeout(Duration::from_secs(2), blocked_dial)
            .await
            .expect("reset_sessions must abort in-flight channel open")
            .unwrap()
            .err()
            .expect("channel open across reset must fail");
        assert!(err.to_string().contains("reset"), "{err}");

        let mut fresh = adapter.dial_tcp(&meta).await.unwrap();
        assert_echo(&mut fresh, b"new-session").await;
        assert_eq!(dialer.dial_count(), 2);
    }

    #[tokio::test]
    async fn concurrent_dials_share_single_session() {
        let control = ServerControl::default();
        let dialer = MockSshDialer::new(control);
        let adapter = Arc::new(test_adapter(Arc::clone(&dialer)));
        let meta = test_metadata();

        let handles: Vec<_> = (0..4)
            .map(|_| {
                let adapter = Arc::clone(&adapter);
                let meta = meta.clone();
                tokio::spawn(async move { adapter.dial_tcp(&meta).await })
            })
            .collect();
        for handle in handles {
            let mut conn = handle.await.unwrap().unwrap();
            assert_echo(&mut conn, b"shared").await;
        }
        assert_eq!(
            dialer.dial_count(),
            1,
            "concurrent dials must share one session"
        );
    }
}
