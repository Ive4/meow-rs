//! Mieru v3 outbound with shared TCP or UDP carriers.

mod carrier;
mod session;
mod socks;
mod wire;

use crate::dialer::{TcpDialer, UdpTarget};
use bytes::Bytes;
use carrier::Carrier;
use meow_common::{
    AdapterType, MeowError, Metadata, Network, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
use session::{Pipe, REQUEST_TIMEOUT};
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

const SOCKS_CONNECT: u8 = 1;
const SOCKS_UDP_ASSOCIATE: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

pub struct MieruOptions {
    pub name: String,
    pub server: String,
    pub ports: RangeInclusive<u16>,
    pub transport: Transport,
    pub username: String,
    pub password: String,
    pub udp: bool,
    pub multiplex: usize,
    pub no_wait: bool,
}

pub struct MieruAdapter {
    name: String,
    address: String,
    server: String,
    ports: RangeInclusive<u16>,
    transport: Transport,
    username: String,
    password: [u8; 32],
    udp: bool,
    multiplex: usize,
    no_wait: bool,
    dialer: Arc<dyn TcpDialer>,
    pool: Mutex<Vec<Arc<Carrier>>>,
    generation: parking_lot::Mutex<CancellationToken>,
    health: ProxyHealth,
}

impl MieruAdapter {
    pub fn new(options: MieruOptions, dialer: Arc<dyn TcpDialer>) -> Result<Self> {
        if options.ports.is_empty() || *options.ports.start() == 0 {
            return Err(proxy_error("invalid server port range"));
        }
        let address = UdpTarget::named(&options.server, *options.ports.start()).to_string();
        let password = wire::password_hash(&options.username, &options.password);
        Ok(Self {
            name: options.name,
            address,
            server: options.server,
            ports: options.ports,
            transport: options.transport,
            username: options.username,
            password,
            udp: options.udp,
            multiplex: options.multiplex,
            no_wait: options.no_wait,
            dialer,
            pool: Mutex::new(Vec::new()),
            generation: parking_lot::Mutex::new(CancellationToken::new()),
            health: ProxyHealth::default(),
        })
    }

    async fn carrier(&self, internal: bool) -> Result<Arc<Carrier>> {
        if self.multiplex == 0 {
            return self.dial_carrier(internal).await;
        }
        let mut pool = self.pool.lock().await;
        pool.retain(|carrier| !carrier.is_closed());
        if pool.len() < self.multiplex {
            let carrier = self.dial_carrier(internal).await?;
            let _generation = self.generation.lock();
            if carrier.is_closed() {
                return Err(proxy_error("carrier closed while dialing"));
            }
            pool.push(Arc::clone(&carrier));
            return Ok(carrier);
        }
        pool.iter()
            .min_by_key(|carrier| carrier.load())
            .cloned()
            .ok_or_else(|| proxy_error("no available carrier"))
    }

    async fn dial_carrier(&self, internal: bool) -> Result<Arc<Carrier>> {
        let port = rand::random_range(self.ports.clone());
        let cipher = wire::Cipher::new(&self.username, &self.password);
        let stop = self.generation.lock().child_token();
        let dial = async {
            match self.transport {
                Transport::Tcp => {
                    let stream = self.dialer.dial(&self.server, port, internal).await?;
                    Ok(Carrier::stream(stream, cipher, stop.clone()))
                }
                Transport::Udp => {
                    let remote = UdpTarget::named(&self.server, port);
                    let socket = self.dialer.dial_udp_conn(remote.clone(), internal).await?;
                    Ok(Carrier::datagrams(socket, remote, cipher, stop.clone()))
                }
            }
        };
        tokio::select! {
            biased;
            () = stop.cancelled() => Err(proxy_error("carrier reset while dialing")),
            result = dial => result,
        }
    }

    async fn connect(&self, metadata: &Metadata, command: u8) -> Result<(Pipe, SocketAddr)> {
        if metadata.dst_port == 0 {
            return Err(proxy_error("missing destination port"));
        }
        let target = if command == SOCKS_CONNECT && !metadata.host.is_empty() {
            UdpTarget::named(&metadata.host, metadata.dst_port)
        } else {
            let ip = metadata
                .dst_ip
                .ok_or_else(|| proxy_error("missing destination address"))?;
            UdpTarget::Addr(SocketAddr::new(ip, metadata.dst_port))
        };
        let request = Bytes::from(socks::request(command, &target)?);
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let carrier = self.carrier(metadata.is_internal()).await?;
            let local = carrier.local;
            let (pipe, ready) = Pipe::open(carrier, request)?;
            if !self.no_wait {
                ready
                    .await
                    .map_err(|_| proxy_error("session ended during target handshake"))??;
            }
            Ok((pipe, local))
        })
        .await
        .map_err(|_| proxy_error("connection timed out"))?
    }
}

#[async_trait::async_trait]
impl ProxyAdapter for MieruAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Mieru
    }

    fn addr(&self) -> &str {
        &self.address
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }

    fn support_udp(&self) -> bool {
        self.udp && (self.transport == Transport::Tcp || self.dialer.supports_udp())
    }

    fn reset_sessions(&self) {
        let mut generation = self.generation.lock();
        generation.cancel();
        *generation = CancellationToken::new();
    }

    fn dialer_hop_network(&self, _flow: Network) -> Network {
        match self.transport {
            Transport::Tcp => Network::Tcp,
            Transport::Udp => Network::Udp,
        }
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let (pipe, _) = self.connect(metadata, SOCKS_CONNECT).await?;
        Ok(Box::new(pipe))
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.support_udp() {
            return Err(MeowError::NotSupported(
                "mieru: UDP forwarding is unavailable".into(),
            ));
        }
        let (pipe, local) = self.connect(metadata, SOCKS_UDP_ASSOCIATE).await?;
        Ok(Box::new(socks::Relay::new(pipe, local)))
    }
}

fn proxy_error(error: impl std::fmt::Display) -> MeowError {
    MeowError::Proxy(format!("mieru: {error}"))
}
