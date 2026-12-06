//! Connected QUIC transport for protocols that negotiate on raw streams.

use boring::ssl::SslRef;
use meow_common::{MeowError, ProxyConn, Result};
use meow_transport::datagram::SocketIo;
use std::future::{poll_fn, Future};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::time::{sleep, sleep_until, Instant};
use tokio_util::sync::CancellationToken;

pub(crate) const MAX_DATAGRAM: usize = 1452;
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_BUFFER: usize = 32 * 1024;

pub(crate) struct WireOptions<'a> {
    pub(crate) protocol: &'static str,
    pub(crate) authentication_errors: &'static [u64],
    pub(crate) sni: Option<&'a str>,
    pub(crate) verify_name: &'a str,
    pub(crate) heartbeat: Duration,
    pub(crate) max_datagram: usize,
    pub(crate) discover_mtu: bool,
}

/// The owning task drives the socket, QUIC timers, and protocol streams.
pub(crate) struct Wire {
    pub(crate) quic: quiche::Connection,
    pub(crate) local: SocketAddr,
    socket: Box<dyn SocketIo>,
    peer: SocketAddr,
    protocol: &'static str,
    authentication_errors: &'static [u64],
    rx: Vec<u8>,
    tx: [u8; MAX_DATAGRAM],
    heartbeat: Duration,
    next_heartbeat: Instant,
    #[cfg(feature = "hysteria")]
    rate_limit: Option<RateLimit>,
}

impl Wire {
    pub(crate) fn new(
        socket: Box<dyn SocketIo>,
        peer: SocketAddr,
        config: &mut quiche::Config,
        options: &WireOptions<'_>,
    ) -> Result<Self> {
        let local = socket.local_addr_hint().unwrap_or_else(|| {
            let ip = if peer.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            };
            SocketAddr::new(ip, 0)
        });
        let protocol_error = |error: quiche::Error| error_for(options.protocol, error);
        config.set_max_send_udp_payload_size(options.max_datagram.clamp(1200, MAX_DATAGRAM));
        config.discover_pmtu(options.discover_mtu);
        let random_id: [u8; quiche::MAX_CONN_ID_LEN] = rand::random();
        let id = quiche::ConnectionId::from_ref(&random_id);
        let mut quic =
            quiche::connect(options.sni, &id, local, peer, config).map_err(protocol_error)?;
        let ssl: &mut SslRef = quic.as_mut();
        let param = ssl.param_mut();
        if let Some(ip) = meow_common::metadata_ip_literal(options.verify_name) {
            param.set_ip(ip)
        } else {
            param.set_host(options.verify_name)
        }
        .map_err(|error| error_for(options.protocol, error))?;
        Ok(Self {
            quic,
            local,
            socket,
            peer,
            protocol: options.protocol,
            authentication_errors: options.authentication_errors,
            rx: vec![0; 65_535],
            tx: [0; MAX_DATAGRAM],
            heartbeat: options.heartbeat,
            next_heartbeat: Instant::now() + options.heartbeat,
            #[cfg(feature = "hysteria")]
            rate_limit: None,
        })
    }

    pub(crate) fn error(&self, message: impl std::fmt::Display) -> MeowError {
        error_for(self.protocol, message)
    }

    pub(crate) async fn establish(&mut self) -> Result<()> {
        self.flush().await?;
        while !self.quic.is_established() {
            self.receive().await?;
            self.flush().await?;
        }
        Ok(())
    }

    pub(crate) fn check_open(&self) -> Result<()> {
        if let Some(error) = self.quic.peer_error() {
            if error.is_app && self.authentication_errors.contains(&error.error_code) {
                return Err(self.error("server rejected authentication"));
            }
            return Err(self.error(format_args!("peer closed QUIC ({:#x})", error.error_code)));
        }
        if self.quic.is_closed() || self.quic.is_draining() {
            return Err(self.error("QUIC connection closed"));
        }
        Ok(())
    }

    #[cfg(feature = "hysteria")]
    pub(crate) fn limit_upload(&mut self, bytes_per_sec: std::num::NonZeroU64) {
        self.rate_limit = Some(RateLimit {
            bytes_per_sec,
            next: Instant::now(),
        });
    }

    pub(crate) async fn flush(&mut self) -> Result<()> {
        loop {
            let size = match self.quic.send(&mut self.tx) {
                Ok((size, _)) => size,
                Err(quiche::Error::Done) => return Ok(()),
                Err(error) => return Err(self.error(error)),
            };
            #[cfg(feature = "hysteria")]
            if let Some(limiter) = &mut self.rate_limit {
                limiter.reserve(size).await;
            }
            let frame = &self.tx[..size];
            let sent = poll_fn(|cx| self.socket.poll_send(cx, frame)).await?;
            if sent != size {
                return Err(
                    io::Error::new(io::ErrorKind::WriteZero, "short QUIC datagram write").into(),
                );
            }
        }
    }

    pub(crate) async fn receive(&mut self) -> Result<()> {
        self.check_open()?;
        let timeout = self.quic.timeout().unwrap_or(IDLE_TIMEOUT);
        let receive = poll_fn(|cx| {
            let mut buf = ReadBuf::new(&mut self.rx);
            match self.socket.poll_recv(cx, &mut buf) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.filled().len())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        });
        tokio::select! {
            size = receive => {
                let info = quiche::RecvInfo { from: self.peer, to: self.local };
                match self.quic.recv(&mut self.rx[..size?], info) {
                    Ok(_) | Err(quiche::Error::Done | quiche::Error::InvalidPacket) => {}
                    Err(err) => return Err(self.error(err)),
                }
            }
            () = sleep(timeout) => self.quic.on_timeout(),
            () = sleep_until(self.next_heartbeat) => {
                self.next_heartbeat = Instant::now() + self.heartbeat;
                if self.quic.is_established() {
                    self.quic.send_ack_eliciting().map_err(|error| self.error(error))?;
                }
            }
        }
        self.check_open()
    }

    pub(crate) async fn write_stream(&mut self, id: u64, mut buf: &[u8], fin: bool) -> Result<()> {
        loop {
            match self.quic.stream_send(id, buf, fin) {
                Ok(n) if n != 0 || buf.is_empty() => {
                    buf = &buf[n..];
                    self.flush().await?;
                    if buf.is_empty() {
                        return Ok(());
                    }
                }
                Ok(_) | Err(quiche::Error::Done | quiche::Error::StreamLimit) => {
                    self.receive().await?;
                    self.flush().await?;
                }
                Err(error) => return Err(self.error(error)),
            }
        }
    }

    pub(crate) async fn read_stream_exact(&mut self, id: u64, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            match self.quic.stream_recv(id, buf) {
                Ok((n, fin)) => {
                    buf = &mut buf[n..];
                    if fin && !buf.is_empty() {
                        return Err(self.error("truncated QUIC stream header"));
                    }
                }
                Err(quiche::Error::Done) => {
                    self.receive().await?;
                    self.flush().await?;
                }
                Err(error) => return Err(self.error(error)),
            }
        }
        Ok(())
    }

    pub(crate) async fn close(&mut self) {
        #[cfg(feature = "hysteria")]
        {
            self.rate_limit = None;
        }
        let _ = self.quic.close(true, 0, b"");
        let _ = tokio::time::timeout(Duration::from_millis(200), self.flush()).await;
    }
}

fn error_for(protocol: &str, message: impl std::fmt::Display) -> MeowError {
    MeowError::Proxy(format!("{protocol}: {message}"))
}

#[cfg(feature = "hysteria")]
struct RateLimit {
    bytes_per_sec: std::num::NonZeroU64,
    next: Instant,
}

#[cfg(feature = "hysteria")]
impl RateLimit {
    async fn reserve(&mut self, size: usize) {
        const BURST: Duration = Duration::from_millis(20);
        let now = Instant::now();
        let baseline = self.next.max(now);
        self.next =
            baseline + Duration::from_secs_f64(size as f64 / self.bytes_per_sec.get() as f64);
        let deadline = self.next.checked_sub(BURST).unwrap_or(now);
        if deadline > now {
            sleep_until(deadline).await;
        }
    }
}

pub(crate) type TcpSetup =
    for<'a> fn(&'a mut Wire) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

pub(crate) struct Tcp {
    io: DuplexStream,
    stop: CancellationToken,
}

impl Tcp {
    pub(crate) fn start(mut wire: Wire, stream_id: u64, setup: Option<TcpSetup>) -> Self {
        let (io, relay) = tokio::io::duplex(TCP_BUFFER);
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        tokio::spawn(async move {
            let transfer = async {
                if let Some(setup) = setup {
                    setup(&mut wire).await?;
                }
                pump_tcp(&mut wire, relay, stream_id).await
            };
            tokio::select! {
                () = cancel.cancelled() => {}
                result = transfer => if let Err(error) = result {
                    tracing::debug!(%error, protocol = wire.protocol, "QUIC TCP relay ended");
                }
            }
            wire.close().await;
        });
        Self { io, stop }
    }
}

impl Drop for Tcp {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl ProxyConn for Tcp {}

impl AsyncRead for Tcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Tcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Keep QUIC packet processing independent of backpressure on either half
/// of the local stream. Each direction holds at most one pending chunk.
async fn pump_tcp(wire: &mut Wire, relay: DuplexStream, id: u64) -> Result<()> {
    let (mut input, mut output) = tokio::io::split(relay);
    let (mut up, mut down) = (vec![0; TCP_BUFFER], vec![0; TCP_BUFFER]);
    let (mut up_range, mut down_range) = (0..0, 0..0);
    let (mut upload_eof, mut sent_fin, mut received_fin) = (false, false, false);
    let mut output_closed = false;
    loop {
        if !sent_fin && (!up_range.is_empty() || upload_eof) {
            match wire.quic.stream_send(id, &up[up_range.clone()], upload_eof) {
                Ok(n) => {
                    up_range.start += n;
                    sent_fin = upload_eof && up_range.is_empty();
                }
                Err(quiche::Error::Done) => {}
                Err(error) => return Err(wire.error(error)),
            }
        }
        if !received_fin && down_range.is_empty() {
            match wire.quic.stream_recv(id, &mut down) {
                Ok((n, fin)) => {
                    down_range = 0..n;
                    received_fin = fin;
                }
                Err(quiche::Error::Done) => {}
                Err(error) => return Err(wire.error(error)),
            }
        }
        if received_fin && down_range.is_empty() && !output_closed {
            output.shutdown().await?;
            output_closed = true;
        }
        wire.flush().await?;
        if sent_fin && output_closed {
            return Ok(());
        }

        tokio::select! {
            received = input.read(&mut up), if up_range.is_empty() && !upload_eof => {
                let n = received?;
                up_range = 0..n;
                upload_eof = n == 0;
            }
            written = output.write(&down[down_range.clone()]), if !down_range.is_empty() => {
                let n = written?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "QUIC TCP reader closed").into());
                }
                down_range.start += n;
            }
            event = wire.receive() => event?,
        }
    }
}
