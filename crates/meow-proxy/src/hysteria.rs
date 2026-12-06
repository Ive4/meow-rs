//! Hysteria v1, using wire protocol version 3 over QUIC.

mod carrier;
mod protocol;
mod udp;

use crate::dialer::{PacketConnSocket, TcpDialer, UdpTarget};
use crate::quic_tls::{client_context, parse_sha256_pin};
use crate::quic_wire::{Tcp, Wire, WireOptions, IDLE_TIMEOUT, MAX_DATAGRAM};
use meow_common::{
    AdapterType, MeowError, Metadata, Network, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
use meow_transport::datagram::SocketIo;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT: Duration = Duration::from_secs(10);
const DEFAULT_STREAM_WINDOW: u64 = 15 * 1024 * 1024;
const DEFAULT_CONNECTION_WINDOW: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HysteriaTransport {
    Udp,
    WeChatVideo,
}

pub struct HysteriaOptions {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub auth: Vec<u8>,
    pub upload: NonZeroU64,
    pub download: NonZeroU64,
    pub transport: HysteriaTransport,
    pub obfs: Option<Vec<u8>>,
    pub sni: Option<String>,
    pub verify_name: Option<String>,
    pub fingerprint: String,
    pub skip_cert_verify: bool,
    pub disable_mtu_discovery: bool,
    pub fast_open: bool,
    pub alpn: Vec<String>,
    pub stream_window: u64,
    pub connection_window: u64,
}

pub struct HysteriaAdapter {
    options: HysteriaOptions,
    address: String,
    dialer: Arc<dyn TcpDialer>,
    quic: Mutex<quiche::Config>,
    health: ProxyHealth,
}

impl HysteriaAdapter {
    pub fn new(options: HysteriaOptions, dialer: Arc<dyn TcpDialer>) -> Result<Self> {
        let pin = parse_sha256_pin(&options.fingerprint).map_err(proxy_error)?;
        let ssl = client_context(options.skip_cert_verify, pin).map_err(proxy_error)?;
        let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl)
            .map_err(proxy_error)?;
        let alpn: Vec<_> = options.alpn.iter().map(String::as_bytes).collect();
        config.set_application_protos(&alpn).map_err(proxy_error)?;
        config.set_max_idle_timeout(IDLE_TIMEOUT.as_millis() as u64);
        let (stream, max_stream) = receive_windows(options.stream_window, DEFAULT_STREAM_WINDOW);
        let (connection, max_connection) =
            receive_windows(options.connection_window, DEFAULT_CONNECTION_WINDOW);
        config.set_initial_max_data(connection);
        config.set_max_connection_window(max_connection);
        config.set_initial_max_stream_data_bidi_local(stream);
        config.set_initial_max_stream_data_bidi_remote(stream);
        config.set_max_stream_window(max_stream);
        config.set_initial_max_streams_bidi(16);
        config.set_initial_max_streams_uni(4);
        config.enable_dgram(true, 128, 128);
        config.set_cc_algorithm(quiche::CongestionControlAlgorithm::Bbr2Gcongestion);
        let address = UdpTarget::named(&options.server, options.port).to_string();
        Ok(Self {
            options,
            address,
            dialer,
            quic: Mutex::new(config),
            health: ProxyHealth::default(),
        })
    }

    async fn connect(&self, internal: bool) -> Result<Wire> {
        let candidates = match UdpTarget::named(&self.options.server, self.options.port) {
            UdpTarget::Addr(addr) => vec![addr],
            UdpTarget::Name { host, port } => meow_common::resolve_host_all(&host, port).await?,
        };
        let per_address =
            REQUEST_TIMEOUT / u32::try_from(candidates.len().max(1)).unwrap_or(u32::MAX);
        let mut last_error = None;
        for address in candidates {
            let candidate = tokio::time::timeout(per_address, self.open(address, internal)).await;
            let error = match candidate {
                Ok(Ok(wire)) => return Ok(wire),
                Ok(Err(error)) => error,
                Err(_) => proxy_error("QUIC handshake or authentication timed out"),
            };
            last_error = MeowError::prefer_errno(last_error, error);
        }
        Err(last_error.unwrap_or_else(|| proxy_error("no server address resolved")))
    }

    async fn open(&self, address: SocketAddr, internal: bool) -> Result<Wire> {
        let address = meow_common::canonical_socket_addr(address);
        let endpoint = self
            .dialer
            .dial_udp_conn(UdpTarget::Addr(address), internal)
            .await?;
        let peer = endpoint.local_udp_destination(address).unwrap_or(address);
        let socket = PacketConnSocket::new(endpoint, address);
        let mtu = self.dialer.is_proxy().then(|| socket.mtu_hint()).flatten();
        let overhead = carrier::overhead(self.options.transport, self.options.obfs.is_some());
        let socket = carrier::wrap(
            Box::new(socket),
            self.options.transport,
            self.options.obfs.as_deref(),
        );
        let name = self.options.sni.as_deref().unwrap_or(&self.options.server);
        let mut wire = Wire::new(
            socket,
            peer,
            &mut self.quic.lock(),
            &WireOptions {
                protocol: "hysteria",
                authentication_errors: &[2],
                sni: meow_common::metadata_ip_literal(name)
                    .is_none()
                    .then_some(name),
                verify_name: self.options.verify_name.as_deref().unwrap_or(name),
                heartbeat: HEARTBEAT,
                max_datagram: mtu.unwrap_or(MAX_DATAGRAM).saturating_sub(overhead),
                discover_mtu: !self.options.disable_mtu_discovery && mtu.is_none(),
            },
        )?;
        protocol::authenticate(&mut wire, &self.options).await?;
        Ok(wire)
    }
}

fn receive_windows(configured: u64, default: u64) -> (u64, u64) {
    if configured == 0 {
        (default / 10, default)
    } else {
        (configured, configured)
    }
}

#[async_trait::async_trait]
impl ProxyAdapter for HysteriaAdapter {
    fn name(&self) -> &str {
        &self.options.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Hysteria
    }

    fn addr(&self) -> &str {
        &self.address
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }

    fn support_udp(&self) -> bool {
        self.dialer.supports_udp()
    }

    fn dialer_hop_network(&self, _flow: Network) -> Network {
        Network::Udp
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
        let mut wire = self.connect(metadata.is_internal()).await?;
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let request = protocol::request(false, &host, metadata.dst_port)?;
            wire.write_stream(protocol::FLOW_STREAM, &request, false)
                .await?;
            if !self.options.fast_open {
                protocol::read_response(&mut wire).await?;
            }
            Ok::<_, MeowError>(())
        })
        .await
        .map_err(|_| proxy_error("TCP request timed out"))??;
        let setup: Option<crate::quic_wire::TcpSetup> = if self.options.fast_open {
            Some(|wire| {
                Box::pin(async move {
                    tokio::time::timeout(REQUEST_TIMEOUT, protocol::read_response(wire))
                        .await
                        .map_err(|_| proxy_error("TCP request timed out"))??;
                    Ok(())
                })
            })
        } else {
            None
        };
        Ok(Box::new(Tcp::start(wire, protocol::FLOW_STREAM, setup)))
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        let target = metadata
            .domain_udp_target()
            .map(|(host, port)| (host.to_string(), port));
        let mut wire = self.connect(metadata.is_internal()).await?;
        let session_id = tokio::time::timeout(REQUEST_TIMEOUT, async {
            let request = protocol::request(true, "", 0)?;
            wire.write_stream(protocol::FLOW_STREAM, &request, false)
                .await?;
            protocol::read_response(&mut wire).await
        })
        .await
        .map_err(|_| proxy_error("UDP association timed out"))??;
        if wire.quic.dgram_max_writable_len().is_none() {
            return Err(proxy_error("server did not negotiate QUIC datagrams"));
        }
        Ok(Box::new(udp::UdpRelay::start(wire, session_id, target)))
    }
}

fn proxy_error(error: impl std::fmt::Display) -> MeowError {
    MeowError::Proxy(format!("hysteria: {error}"))
}
