use super::{proxy_error, Credentials, TuicOptions};
use crate::dialer::PacketConnSocket;
use crate::quic_tls::{client_context, parse_sha256_pin};
use boring::ssl::SslRef;
use foreign_types::ForeignTypeRef;
use meow_common::{ProxyConn, Result};
use meow_transport::datagram::SocketIo;
use parking_lot::Mutex;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::time::{sleep, sleep_until, Instant};
use tokio_util::sync::CancellationToken;

const QUIC_PAYLOAD: usize = 1452;
const TCP_STREAM: u64 = 0;
const AUTH_STREAM: u64 = 2;
const TCP_BUFFER: usize = 32 * 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn config(options: &TuicOptions) -> Result<quiche::Config> {
    let pin = parse_sha256_pin(&options.fingerprint).map_err(proxy_error)?;
    let ssl = client_context(options.skip_cert_verify, pin).map_err(proxy_error)?;
    let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl)
        .map_err(proxy_error)?;
    let alpn: Vec<&[u8]> = options.alpn.iter().map(String::as_bytes).collect();
    config.set_application_protos(&alpn).map_err(proxy_error)?;
    config.set_max_idle_timeout(IDLE_TIMEOUT.as_millis() as u64);
    config.set_initial_max_data(options.connection_window);
    config.set_max_connection_window(options.connection_window);
    config.set_initial_max_stream_data_bidi_local(options.stream_window);
    config.set_initial_max_stream_data_bidi_remote(options.stream_window);
    config.set_initial_max_stream_data_uni(options.stream_window);
    config.set_max_stream_window(options.stream_window);
    config.set_initial_max_streams_bidi(options.max_streams);
    config.set_initial_max_streams_uni(options.max_streams);
    config.enable_dgram(true, 128, 128);
    let congestion = match options.congestion.as_str() {
        "cubic" => quiche::CongestionControlAlgorithm::CUBIC,
        "new_reno" => quiche::CongestionControlAlgorithm::Reno,
        "bbr" => quiche::CongestionControlAlgorithm::Bbr2Gcongestion,
        _ => return Err(proxy_error("unknown congestion-controller")),
    };
    config.set_cc_algorithm(congestion);
    if let Some(window) = options.congestion_window {
        config.set_initial_congestion_window_packets(window);
    }
    Ok(config)
}

/// Owns the QUIC state and the connected UDP carrier. Only its driving task
/// polls the socket or advances the retransmission timer.
pub(super) struct Wire {
    pub(super) quic: quiche::Connection,
    socket: PacketConnSocket,
    pub(super) local: SocketAddr,
    peer: SocketAddr,
    rx: Vec<u8>,
    tx: [u8; QUIC_PAYLOAD],
    heartbeat: Duration,
    next_heartbeat: Instant,
}

impl Wire {
    pub(super) fn new(
        socket: PacketConnSocket,
        peer: SocketAddr,
        config: &Mutex<quiche::Config>,
        options: &TuicOptions,
        through_proxy: bool,
    ) -> Result<Self> {
        let local = socket.local_addr_hint().unwrap_or_else(|| {
            let ip = if peer.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            };
            SocketAddr::new(ip, 0)
        });
        let mut config = config.lock();
        // PacketConnSocket's hint leaves room for a front's wire headers.
        let mtu = if through_proxy {
            socket.mtu_hint()
        } else {
            None
        };
        config.set_max_send_udp_payload_size(mtu.unwrap_or(QUIC_PAYLOAD).clamp(1200, QUIC_PAYLOAD));
        config.discover_pmtu(!options.disable_mtu_discovery && mtu.is_none());
        let random_id: [u8; quiche::MAX_CONN_ID_LEN] = rand::random();
        let id = quiche::ConnectionId::from_ref(&random_id);
        let server_name = options.sni.as_deref().unwrap_or(&options.server);
        let sni = (!options.disable_sni && meow_common::metadata_ip_literal(server_name).is_none())
            .then_some(server_name);
        let mut quic = quiche::connect(sni, &id, local, peer, &mut config).map_err(proxy_error)?;
        // Certificate identity can be set independently of the SNI extension.
        let verify_name = options.name_cert_verify.as_deref().unwrap_or(server_name);
        let ssl: &mut SslRef = quic.as_mut();
        let param = ssl.param_mut();
        if let Some(ip) = meow_common::metadata_ip_literal(verify_name) {
            param.set_ip(ip).map_err(proxy_error)?;
        } else {
            param.set_host(verify_name).map_err(proxy_error)?;
        }
        Ok(Self {
            quic,
            socket,
            local,
            peer,
            rx: vec![0; 65_535],
            tx: [0; QUIC_PAYLOAD],
            heartbeat: options.heartbeat,
            next_heartbeat: Instant::now() + options.heartbeat,
        })
    }

    pub(super) async fn authenticate(&mut self, credentials: &Credentials) -> Result<()> {
        self.flush().await?;
        while !self.quic.is_established() {
            self.receive().await?;
            self.flush().await?;
        }
        let mut message = vec![credentials.version(), 0];
        match credentials {
            Credentials::Token(token) => {
                message.extend_from_slice(blake3::hash(token.as_bytes()).as_bytes());
            }
            Credentials::User { uuid, password } => {
                let mut proof = [0; 32];
                let ssl: &mut SslRef = self.quic.as_mut();
                // SAFETY: BoringSSL takes these byte strings as pointer/length
                // pairs. They remain live for the call and it writes exactly
                // proof.len() bytes. The protocol label is a raw UUID.
                let ok = unsafe {
                    boring_sys::SSL_export_keying_material(
                        ssl.as_ptr(),
                        proof.as_mut_ptr(),
                        proof.len(),
                        uuid.as_ptr().cast(),
                        uuid.len(),
                        password.as_bytes().as_ptr(),
                        password.len(),
                        1,
                    )
                };
                if ok != 1 {
                    return Err(proxy_error("TLS exporter failed"));
                }
                message.extend_from_slice(uuid);
                message.extend_from_slice(&proof);
            }
        }
        self.write_stream(AUTH_STREAM, &message, true).await
    }

    pub(super) fn check_open(&self) -> Result<()> {
        if let Some(error) = self.quic.peer_error() {
            if error.is_app && matches!(error.error_code, 0xffff_fff1 | 0xffff_fff2) {
                return Err(proxy_error("server rejected authentication"));
            }
            return Err(proxy_error(format_args!(
                "peer closed QUIC ({:#x})",
                error.error_code
            )));
        }
        if self.quic.is_closed() || self.quic.is_draining() {
            return Err(proxy_error("QUIC connection closed"));
        }
        Ok(())
    }

    pub(super) async fn flush(&mut self) -> Result<()> {
        loop {
            let size = match self.quic.send(&mut self.tx) {
                Ok((size, _)) => size,
                Err(quiche::Error::Done) => return Ok(()),
                Err(error) => return Err(proxy_error(error)),
            };
            let frame = &self.tx[..size];
            let sent = poll_fn(|cx| self.socket.poll_send(cx, frame)).await?;
            if sent != size {
                return Err(
                    io::Error::new(io::ErrorKind::WriteZero, "short QUIC datagram write").into(),
                );
            }
        }
    }

    pub(super) async fn receive(&mut self) -> Result<()> {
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
                    Err(err) => return Err(proxy_error(err)),
                }
            }
            () = sleep(timeout) => self.quic.on_timeout(),
            () = sleep_until(self.next_heartbeat) => {
                self.next_heartbeat = Instant::now() + self.heartbeat;
                if self.quic.is_established() {
                    self.quic.send_ack_eliciting().map_err(proxy_error)?;
                }
            }
        }
        self.check_open()
    }

    pub(super) async fn write_stream(&mut self, id: u64, mut buf: &[u8], fin: bool) -> Result<()> {
        loop {
            match self.quic.stream_send(id, buf, fin) {
                Ok(0) if !buf.is_empty() => {
                    self.receive().await?;
                    self.flush().await?;
                }
                Ok(n) => {
                    buf = &buf[n..];
                    self.flush().await?;
                    if buf.is_empty() {
                        return Ok(());
                    }
                }
                Err(quiche::Error::Done | quiche::Error::StreamLimit) => {
                    self.receive().await?;
                    self.flush().await?;
                }
                Err(error) => return Err(proxy_error(error)),
            }
        }
    }

    pub(super) async fn read_connect_response(&mut self) -> Result<()> {
        let mut response = [0; 3];
        let mut received = 0;
        while received < response.len() {
            match self.quic.stream_recv(TCP_STREAM, &mut response[received..]) {
                Ok((n, fin)) => {
                    received += n;
                    if fin && received != response.len() {
                        return Err(proxy_error("truncated v4 CONNECT response"));
                    }
                }
                Err(quiche::Error::Done) => {
                    self.receive().await?;
                    self.flush().await?;
                }
                Err(error) => return Err(proxy_error(error)),
            }
        }
        if response != [4, 0xff, 0] {
            return Err(proxy_error("v4 CONNECT rejected"));
        }
        Ok(())
    }

    pub(super) async fn close(&mut self) {
        let _ = self.quic.close(true, 0, b"");
        let _ = tokio::time::timeout(Duration::from_millis(200), self.flush()).await;
    }
}

pub(super) struct Tcp {
    io: DuplexStream,
    stop: CancellationToken,
}

impl Tcp {
    pub(super) fn start(mut wire: Wire, read_response: bool) -> Self {
        let (io, relay) = tokio::io::duplex(TCP_BUFFER);
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        tokio::spawn(async move {
            let transfer = async {
                if read_response {
                    wire.read_connect_response().await?;
                }
                pump_tcp(&mut wire, relay).await
            };
            tokio::select! {
                () = cancel.cancelled() => {}
                result = transfer => if let Err(error) = result { tracing::debug!(%error, "TUIC TCP relay ended"); }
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
async fn pump_tcp(wire: &mut Wire, relay: DuplexStream) -> Result<()> {
    let (mut input, mut output) = tokio::io::split(relay);
    let (mut up, mut down) = (vec![0; TCP_BUFFER], vec![0; TCP_BUFFER]);
    let (mut up_range, mut down_range) = (0..0, 0..0);
    let (mut upload_eof, mut sent_fin, mut received_fin) = (false, false, false);
    let mut output_closed = false;
    loop {
        if !sent_fin && (!up_range.is_empty() || upload_eof) {
            match wire
                .quic
                .stream_send(TCP_STREAM, &up[up_range.clone()], upload_eof)
            {
                Ok(n) => {
                    up_range.start += n;
                    sent_fin = upload_eof && up_range.is_empty();
                }
                Err(quiche::Error::Done) => {}
                Err(error) => return Err(proxy_error(error)),
            }
        }
        if !received_fin && down_range.is_empty() {
            match wire.quic.stream_recv(TCP_STREAM, &mut down) {
                Ok((n, fin)) => {
                    down_range = 0..n;
                    received_fin = fin;
                }
                Err(quiche::Error::Done) => {}
                Err(error) => return Err(proxy_error(error)),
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
                if n == 0 { return Err(io::Error::new(io::ErrorKind::WriteZero, "TUIC TCP reader closed").into()); }
                down_range.start += n;
            }
            event = wire.receive() => event?,
        }
    }
}
