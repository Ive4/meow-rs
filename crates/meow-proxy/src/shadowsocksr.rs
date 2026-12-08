//! Legacy ShadowsocksR client transport. SSR obfuscation applies only to TCP.

mod chain;
mod crypto;
mod obfs;
mod protocol;
mod stream;

use crate::dialer::{TcpDialer, UdpTarget};
use async_trait::async_trait;
use crypto::CipherConfig;
use meow_common::{
    AdapterType, MeowError, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result,
};
use obfs::Obfs;
use parking_lot::Mutex;
use protocol::{AuthSequence, Protocol};
use shadowsocks::relay::socks5::Address;
use std::io::{self, Cursor};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub struct SsrOptions<'a> {
    pub name: &'a str,
    pub server: &'a str,
    pub port: u16,
    pub password: &'a str,
    pub cipher: &'a str,
    pub protocol: &'a str,
    pub protocol_param: &'a str,
    pub obfs: &'a str,
    pub obfs_param: &'a str,
    pub udp: bool,
}

pub struct SsrAdapter {
    name: String,
    server: String,
    port: u16,
    address: String,
    dialer: Arc<dyn TcpDialer>,
    health: ProxyHealth,
    settings: Arc<Settings>,
    obfs: Obfs,
    sequence: Mutex<AuthSequence>,
    udp: bool,
}

struct Settings {
    cipher: CipherConfig,
    protocol: Protocol,
}

impl SsrAdapter {
    pub fn new(options: &SsrOptions<'_>, dialer: Arc<dyn TcpDialer>) -> Result<Self> {
        let cipher = CipherConfig::new(options.cipher, options.password)?;
        let obfs = Obfs::new(options, cipher.iv_len())?;
        let protocol = Protocol::new(
            options.protocol,
            options.protocol_param,
            cipher.key(),
            obfs.overhead(),
        )?;
        let endpoint = UdpTarget::named(options.server, options.port);
        Ok(Self {
            name: options.name.to_string(),
            server: options.server.to_string(),
            port: options.port,
            address: endpoint.to_string(),
            dialer,
            health: ProxyHealth::new(),
            settings: Arc::new(Settings { cipher, protocol }),
            obfs,
            sequence: Mutex::new(AuthSequence::default()),
            udp: options.udp,
        })
    }

    async fn wrap_stream<S>(&self, inner: S, metadata: &Metadata) -> Result<Box<dyn ProxyConn>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    {
        let target = match (metadata.host.is_empty(), metadata.dst_ip) {
            (true, Some(ip)) => Address::SocketAddress(SocketAddr::new(ip, metadata.dst_port)),
            _ => domain_target(&metadata.host, metadata.dst_port)?,
        };
        let mut header = Vec::new();
        target.write_to_buf(&mut header);
        let auth = self.sequence.lock().next();
        let first_flight = stream::connect(inner, &self.settings, &self.obfs, &auth, &header);
        let conn = tokio::time::timeout(Duration::from_secs(10), first_flight)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ssr: handshake timed out"))??;
        Ok(Box::new(conn))
    }
}

#[async_trait]
impl ProxyAdapter for SsrAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::ShadowsocksR
    }

    fn addr(&self) -> &str {
        &self.address
    }

    fn support_udp(&self) -> bool {
        self.udp && self.dialer.supports_udp()
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let inner = self
            .dialer
            .dial(&self.server, self.port, metadata.is_internal())
            .await?;
        self.wrap_stream(inner, metadata).await
    }

    async fn connect_over(
        &self,
        stream: Box<dyn ProxyConn>,
        metadata: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        self.wrap_stream(stream, metadata).await
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.support_udp() {
            return Err(MeowError::NotSupported(
                "ssr: UDP unavailable for this node or its dialer".into(),
            ));
        }
        let bound_target = metadata
            .domain_udp_target()
            .map(|(host, port)| domain_target(host, port))
            .transpose()?;
        let endpoint = UdpTarget::named(&self.server, self.port);
        let conn = self
            .dialer
            .dial_udp_conn(endpoint.clone(), metadata.is_internal())
            .await?;
        Ok(Box::new(UdpRelay {
            conn,
            endpoint,
            bound_target,
            settings: Arc::clone(&self.settings),
        }))
    }
}

fn domain_target(host: &str, port: u16) -> Result<Address> {
    if host.is_empty() || host.len() > u8::MAX as usize {
        return Err(MeowError::NotSupported(
            "ssr: domain target must contain 1 to 255 bytes".into(),
        ));
    }
    Ok(Address::DomainNameAddress(host.to_string(), port))
}

struct UdpRelay {
    conn: Arc<dyn ProxyPacketConn>,
    endpoint: UdpTarget,
    bound_target: Option<Address>,
    settings: Arc<Settings>,
}

#[async_trait]
impl ProxyPacketConn for UdpRelay {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut wire = vec![0; buf.len().saturating_add(512).min(65535)];
        loop {
            tokio::task::consume_budget().await;
            let (n, src) = self.conn.read_packet(&mut wire).await?;
            if !src.ip().is_unspecified() && !self.endpoint.src_matches(src) {
                continue;
            }
            let Some((iv, payload)) = wire[..n].split_at_mut_checked(self.settings.cipher.iv_len())
            else {
                continue;
            };
            if self.settings.cipher.start(iv).decrypt(payload).is_err() {
                continue;
            }
            let Some(payload) = self.settings.protocol.decode_udp(payload) else {
                continue;
            };
            let mut cursor = Cursor::new(payload);
            let Ok(Address::SocketAddress(src)) = Address::read_cursor(&mut cursor) else {
                continue;
            };
            let data = &payload[cursor.position() as usize..];
            let len = data.len().min(buf.len());
            buf[..len].copy_from_slice(&data[..len]);
            return Ok((len, src));
        }
    }

    async fn write_packet(&self, data: &[u8], addr: &SocketAddr) -> Result<usize> {
        let mut payload = Vec::with_capacity(data.len() + 160);
        let ip_target = Address::SocketAddress(*addr);
        self.bound_target
            .as_ref()
            .unwrap_or(&ip_target)
            .write_to_buf(&mut payload);
        payload.extend_from_slice(data);
        self.settings.protocol.encode_udp(&mut payload);
        let mut wire = self.settings.cipher.random_iv();
        let mut cipher = self.settings.cipher.start(&wire);
        cipher.encrypt(&mut payload)?;
        wire.extend_from_slice(&payload);
        if wire.len() > 65507 {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "ssr: UDP packet too large").into(),
            );
        }
        if self
            .conn
            .write_packet(&wire, &self.endpoint.write_dst())
            .await?
            != wire.len()
        {
            return Err(
                io::Error::new(io::ErrorKind::WriteZero, "ssr: incomplete UDP write").into(),
            );
        }
        Ok(data.len())
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        self.conn.local_addr()
    }

    fn close(&self) -> Result<()> {
        self.conn.close()
    }

    fn supports_write_quiescence(&self) -> bool {
        self.conn.supports_write_quiescence()
    }

    async fn writes_quiesced(&self) {
        self.conn.writes_quiesced().await;
    }

    fn is_closed(&self) -> bool {
        self.conn.is_closed()
    }
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_transport::Stream;
    use std::time::Duration;
    use tokio::sync::Notify;

    struct Front {
        settles: bool,
        closed: Notify,
        released: Notify,
    }

    #[async_trait]
    impl ProxyPacketConn for Front {
        async fn read_packet(&self, _buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            std::future::pending().await
        }

        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
            Ok(buf.len())
        }

        fn local_addr(&self) -> Result<SocketAddr> {
            Ok("127.0.0.1:14000".parse().unwrap())
        }

        fn close(&self) -> Result<()> {
            self.closed.notify_one();
            Ok(())
        }

        fn supports_write_quiescence(&self) -> bool {
            self.settles
        }

        async fn writes_quiesced(&self) {
            self.released.notified().await;
        }
    }

    struct Dialer(Arc<Front>);

    #[async_trait]
    impl TcpDialer for Dialer {
        async fn dial(&self, _: &str, _: u16, _: bool) -> io::Result<Box<dyn Stream>> {
            unreachable!("UDP-only test dialer")
        }

        fn supports_udp(&self) -> bool {
            true
        }

        async fn dial_udp_conn(
            &self,
            remote: UdpTarget,
            _: bool,
        ) -> io::Result<Arc<dyn ProxyPacketConn>> {
            assert_eq!(remote, UdpTarget::named("127.0.0.1", 14000));
            Ok(Arc::clone(&self.0) as Arc<dyn ProxyPacketConn>)
        }
    }

    #[tokio::test]
    async fn udp_writes_quiesced_follows_the_actual_ssr_front() {
        for settles in [false, true] {
            let front = Arc::new(Front {
                settles,
                closed: Notify::new(),
                released: Notify::new(),
            });
            let adapter = SsrAdapter::new(
                &SsrOptions {
                    name: "fixture",
                    server: "127.0.0.1",
                    port: 14000,
                    password: "fixture",
                    cipher: "aes-128-cfb",
                    protocol: "origin",
                    protocol_param: "",
                    obfs: "plain",
                    obfs_param: "",
                    udp: true,
                },
                Arc::new(Dialer(Arc::clone(&front))),
            )
            .unwrap();
            let conn = adapter.dial_udp(&Metadata::default()).await.unwrap();
            assert_eq!(conn.supports_write_quiescence(), settles);
            let target = "192.0.2.1:53".parse().unwrap();
            assert_eq!(conn.write_packet(b"ordinary", &target).await.unwrap(), 8);
            conn.close().unwrap();
            tokio::time::timeout(Duration::from_secs(1), front.closed.notified())
                .await
                .unwrap();
            if settles {
                let mut settle = std::pin::pin!(conn.writes_quiesced());
                let pending = std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(
                        std::future::Future::poll(settle.as_mut(), cx).is_pending(),
                    )
                })
                .await;
                assert!(pending, "the wrapper must wait for the effective front");
                front.released.notify_one();
                tokio::time::timeout(Duration::from_secs(1), settle)
                    .await
                    .unwrap();
            }
        }
    }
}
