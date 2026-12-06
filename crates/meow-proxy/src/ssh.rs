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
use tokio::sync::Mutex;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
type Session = client::Handle<HostKeys>;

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
    session: Mutex<Option<Arc<Session>>>,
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
            session: Mutex::new(None),
            health: ProxyHealth::default(),
        })
    }

    async fn session(&self, internal: bool) -> Result<Arc<Session>> {
        let mut cached = self.session.lock().await;
        if let Some(session) = cached.as_ref().filter(|session| !session.is_closed()) {
            return Ok(Arc::clone(session));
        }
        let stream = self.dialer.dial(&self.server, self.port, internal).await?;
        let mut session =
            client::connect_stream(Arc::clone(&self.config), stream, self.host_keys.clone())
                .await
                .map_err(|error| proxy_error(format_args!("handshake failed: {error}")))?;
        self.authenticate(&mut session).await?;
        let session = Arc::new(session);
        *cached = Some(Arc::clone(&session));
        Ok(session)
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
            let session = self.session(metadata.is_internal()).await?;
            let channel = session
                .channel_open_direct_tcpip(host, u32::from(metadata.dst_port), "0.0.0.0", 0)
                .await
                .map_err(|error| proxy_error(format_args!("direct-tcpip failed: {error}")))?;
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
