//! TUIC v4 and v5 over the kernel's BoringSSL-backed QUIC transport.

mod packet;
mod transport;

use crate::dialer::{PacketConnSocket, TcpDialer, UdpTarget};
use meow_common::{
    AdapterType, MeowError, Metadata, Network, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
use parking_lot::Mutex;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

pub enum Credentials {
    Token(String),
    User { uuid: [u8; 16], password: String },
}

impl Credentials {
    fn version(&self) -> u8 {
        match self {
            Self::Token(_) => 4,
            Self::User { .. } => 5,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RelayMode {
    Native,
    Quic,
}

pub struct TuicOptions {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
    pub sni: Option<String>,
    pub disable_sni: bool,
    pub name_cert_verify: Option<String>,
    pub skip_cert_verify: bool,
    pub fingerprint: String,
    pub alpn: Vec<String>,
    pub credentials: Credentials,
    pub relay: RelayMode,
    pub request_timeout: Duration,
    pub heartbeat: Duration,
    pub fast_open: bool,
    pub max_payload: usize,
    pub max_datagram: usize,
    pub max_streams: u64,
    pub stream_window: u64,
    pub connection_window: u64,
    pub congestion: String,
    pub congestion_window: Option<usize>,
    pub disable_mtu_discovery: bool,
}

pub struct TuicAdapter {
    options: TuicOptions,
    address: String,
    dialer: Arc<dyn TcpDialer>,
    quic: Mutex<quiche::Config>,
    health: ProxyHealth,
}

impl TuicAdapter {
    pub fn new(options: TuicOptions, dialer: Arc<dyn TcpDialer>) -> Result<Self> {
        let quic = transport::config(&options)?;
        let address = match options
            .ip
            .or_else(|| meow_common::metadata_ip_literal(&options.server))
        {
            Some(ip) => SocketAddr::new(ip, options.port).to_string(),
            None => format!("{}:{}", options.server, options.port),
        };
        Ok(Self {
            options,
            address,
            dialer,
            quic: Mutex::new(quic),
            health: ProxyHealth::default(),
        })
    }

    async fn connect(&self, internal: bool) -> Result<transport::Wire> {
        let options = &self.options;
        let target = options.ip.map_or_else(
            || UdpTarget::named(&options.server, options.port),
            |ip| UdpTarget::Addr(SocketAddr::new(ip, options.port)),
        );
        if self.dialer.is_proxy() && matches!(&target, UdpTarget::Name { .. }) {
            match self.open(target.clone(), internal).await {
                Ok(connection) => return Ok(connection),
                Err(MeowError::Io(error)) if error.kind() == std::io::ErrorKind::Unsupported => {}
                Err(error) => return Err(error),
            }
        }
        let candidates = match target {
            UdpTarget::Addr(addr) => vec![addr],
            UdpTarget::Name { host, port } => meow_common::resolve_host_all(&host, port).await?,
        };
        let mut last_error = None;
        let per_address =
            options.request_timeout / u32::try_from(candidates.len().max(1)).unwrap_or(u32::MAX);
        for address in candidates {
            let error = match tokio::time::timeout(
                per_address,
                self.open(UdpTarget::Addr(address), internal),
            )
            .await
            {
                Ok(Ok(connection)) => return Ok(connection),
                Ok(Err(error)) => error,
                Err(_) => proxy_error("server handshake timed out"),
            };
            last_error = MeowError::prefer_errno(last_error, error);
        }
        Err(last_error.unwrap_or_else(|| proxy_error("no server address resolved")))
    }

    async fn open(&self, target: UdpTarget, internal: bool) -> Result<transport::Wire> {
        let write_dst = meow_common::canonical_socket_addr(target.write_dst());
        let conn = self.dialer.dial_udp_conn(target, internal).await?;
        let peer = conn.local_udp_destination(write_dst).unwrap_or(write_dst);
        let socket = PacketConnSocket::new(conn, write_dst);
        let mut wire = transport::connect(
            socket,
            peer,
            &self.quic,
            &self.options,
            self.dialer.is_proxy(),
        )?;
        transport::authenticate(&mut wire, &self.options.credentials).await?;
        Ok(wire)
    }
}

#[async_trait::async_trait]
impl ProxyAdapter for TuicAdapter {
    fn name(&self) -> &str {
        &self.options.name
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Tuic
    }
    fn addr(&self) -> &str {
        &self.address
    }
    fn support_udp(&self) -> bool {
        true
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn dialer_hop_network(&self, _network: Network) -> Network {
        Network::Udp
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let options = &self.options;
        let version = options.credentials.version();
        let address = if metadata.host.is_empty() {
            metadata
                .dst_ip
                .map(|ip| UdpTarget::Addr(SocketAddr::new(ip, metadata.dst_port)))
                .ok_or_else(|| proxy_error("missing TCP destination"))?
        } else {
            UdpTarget::named(&metadata.host, metadata.dst_port)
        };
        let mut header = vec![version, 1];
        write_address(&mut header, &address)?;
        let wait_for_response = version == 4 && !options.fast_open;
        let wire = timeout(options.request_timeout, async {
            let mut wire = self.connect(metadata.is_internal()).await?;
            wire.write_stream(0, &header, false).await?;
            if wait_for_response {
                transport::read_connect_response(&mut wire).await?;
            }
            Ok(wire)
        })
        .await?;
        Ok(Box::new(transport::start_tcp(
            wire,
            version == 4 && !wait_for_response,
        )))
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        let options = &self.options;
        let wire = timeout(
            options.request_timeout,
            self.connect(metadata.is_internal()),
        )
        .await?;
        let session = packet::Udp::start(
            wire,
            options.credentials.version(),
            options.relay,
            options.max_payload,
            options.max_datagram,
        );
        Ok(Box::new(session))
    }
}

async fn timeout<T>(
    duration: Duration,
    future: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(duration, future)
        .await
        .map_err(|_| proxy_error("request timed out"))?
}

fn proxy_error(message: impl std::fmt::Display) -> MeowError {
    MeowError::Proxy(format!("tuic: {message}"))
}

fn write_address(buf: &mut Vec<u8>, target: &UdpTarget) -> Result<()> {
    let port = match target {
        UdpTarget::Addr(SocketAddr::V4(addr)) => {
            buf.push(1);
            buf.extend_from_slice(&addr.ip().octets());
            addr.port()
        }
        UdpTarget::Addr(SocketAddr::V6(addr)) => {
            buf.push(2);
            buf.extend_from_slice(&addr.ip().octets());
            addr.port()
        }
        UdpTarget::Name { host, port } => {
            let len = u8::try_from(host.len())
                .map_err(|_| proxy_error("destination name is too long"))?;
            if len == 0 {
                return Err(proxy_error("destination name is empty"));
            }
            buf.extend_from_slice(&[0, len]);
            buf.extend_from_slice(host.as_bytes());
            *port
        }
    };
    if port == 0 {
        return Err(proxy_error("destination port is zero"));
    }
    buf.extend_from_slice(&port.to_be_bytes());
    Ok(())
}
