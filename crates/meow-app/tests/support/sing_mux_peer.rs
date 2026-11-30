use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{bail, ensure, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::{JoinError, JoinSet};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use super::vless_peer::{self, Destination};

#[path = "sing_mux_peer/smux.rs"]
mod smux;

pub const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const UUID_BYTES: [u8; 16] = *b"\xb8\x31\x38\x1d\x63\x24\x4d\x53\xad\x4f\x8c\xda\x48\xb3\x08\x11";
const PIPE_SIZE: usize = 32 * 1024;
const PADDED_FRAMES: usize = 16;
const REPLY_PADDING: [u8; 256] = [0x5a; 256];

#[derive(Clone, Copy, Debug)]
pub enum Protocol {
    Smux,
    Yamux,
    H2Mux,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Smux => "smux",
            Self::Yamux => "yamux",
            Self::H2Mux => "h2mux",
        }
    }

    fn wire_id(self) -> u8 {
        match self {
            Self::Smux => 0,
            Self::Yamux => 1,
            Self::H2Mux => 2,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Origins {
    pub echo: SocketAddr,
    pub slow: Option<SocketAddr>,
}

#[derive(Default)]
pub struct Activity {
    pub first_fin: Notify,
    pub client_raw: AtomicBool,
    pub peer_raw: AtomicBool,
}

pub async fn serve(
    listener: TcpListener,
    protocol: Protocol,
    padded: bool,
    origins: Origins,
    activity: &Activity,
) -> Result<()> {
    let (mut socket, _) = listener.accept().await?;
    socket.set_nodelay(true)?;
    let session = async {
        let dest = vless_peer::read_request(&mut socket, &UUID_BYTES).await?;
        ensure!(
            dest == Destination::SingMux,
            "expected VLESS sing-mux, got {dest:?}"
        );
        read_mux_preface(&mut socket, protocol, padded).await?;
        socket.write_all(vless_peer::ACCEPT).await?;
        if !padded {
            return serve_session(socket, protocol, origins, activity).await;
        }

        let (transport, session) = tokio::io::duplex(PIPE_SIZE);
        let (mux_read, mux_write) = tokio::io::split(transport);
        let (net_read, net_write) = socket.into_split();
        tokio::try_join!(
            serve_session(session, protocol, origins, activity),
            read_padding(net_read, mux_write, &activity.client_raw),
            write_padding(mux_read, net_write, &activity.peer_raw),
        )?;
        Ok(())
    };
    tokio::select! {
        result = session => result,
        next = listener.accept() => {
            next?;
            bail!("client opened a second physical VLESS session");
        }
    }
}

async fn read_mux_preface(socket: &mut TcpStream, protocol: Protocol, padded: bool) -> Result<()> {
    let mut prefix = [0; 2];
    socket
        .read_exact(&mut prefix)
        .await
        .context("sing-mux request")?;
    ensure!(
        prefix == [u8::from(padded), protocol.wire_id()],
        "wrong {protocol:?} preface for padding={padded}: {prefix:02x?}"
    );
    if padded {
        ensure!(
            socket.read_u8().await? == 1,
            "expected sing-mux padding flag"
        );
        let count = checked_padding(socket.read_u16().await?)?;
        socket.read_exact(&mut [0; 767][..count]).await?;
    }
    Ok(())
}

fn checked_padding(count: u16) -> Result<usize> {
    ensure!(
        (256..=767).contains(&count),
        "wrong sing-mux padding length {count}"
    );
    Ok(usize::from(count))
}

async fn read_padding(
    mut net: impl AsyncRead + Unpin,
    mut mux: impl AsyncWrite + Unpin,
    reached_raw: &AtomicBool,
) -> Result<()> {
    let mut payload = vec![0; u16::MAX as usize];
    let mut padding = [0; 767];
    for _ in 0..PADDED_FRAMES {
        let size = usize::from(net.read_u16().await?);
        let pad = checked_padding(net.read_u16().await?)?;
        ensure!(size != 0, "empty sing-mux padding payload");
        net.read_exact(&mut payload[..size]).await?;
        net.read_exact(&mut padding[..pad]).await?;
        mux.write_all(&payload[..size]).await?;
    }
    copy_after_padding(net, mux, reached_raw).await
}

async fn write_padding(
    mut mux: impl AsyncRead + Unpin,
    mut net: impl AsyncWrite + Unpin,
    reached_raw: &AtomicBool,
) -> Result<()> {
    let mut payload = vec![0; PIPE_SIZE];
    for _ in 0..PADDED_FRAMES {
        let size = mux.read(&mut payload).await?;
        ensure!(size != 0, "peer closed before sending 16 padded frames");
        net.write_u16(size as u16).await?;
        net.write_u16(256).await?;
        net.write_all(&payload[..size]).await?;
        net.write_all(&REPLY_PADDING).await?;
    }
    copy_after_padding(mux, net, reached_raw).await
}

async fn copy_after_padding(
    mut source: impl AsyncRead + Unpin,
    mut sink: impl AsyncWrite + Unpin,
    reached_raw: &AtomicBool,
) -> Result<()> {
    let first_raw = source.read_u8().await?;
    reached_raw.store(true, Ordering::Relaxed);
    sink.write_u8(first_raw).await?;
    tokio::io::copy(&mut source, &mut sink).await?;
    sink.shutdown().await?;
    Ok(())
}

async fn serve_session(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    protocol: Protocol,
    origins: Origins,
    activity: &Activity,
) -> Result<()> {
    match protocol {
        Protocol::Smux => smux::serve(io, origins, activity).await,
        Protocol::Yamux => serve_yamux(io, origins).await,
        Protocol::H2Mux => serve_h2mux(io, origins).await,
    }
}

async fn relay(mut io: impl AsyncRead + AsyncWrite + Unpin, origins: Origins) -> Result<()> {
    let mut request = [0; 9];
    io.read_exact(&mut request)
        .await
        .context("sing-mux stream request")?;
    ensure!(
        request[..3] == [0, 0, 1],
        "expected sing-mux TCP IPv4: {request:02x?}"
    );
    let ip = [request[3], request[4], request[5], request[6]];
    let dest = SocketAddr::from((ip, u16::from_be_bytes([request[7], request[8]])));
    ensure!(
        dest.ip().is_loopback() && (dest == origins.echo || Some(dest) == origins.slow),
        "unexpected sing-mux stream destination {dest}"
    );
    let mut target = TcpStream::connect(dest)
        .await
        .context("connect fixture origin")?;
    target.set_nodelay(true)?;
    io.write_u8(0).await?;
    tokio::io::copy_bidirectional(&mut io, &mut target).await?;
    Ok(())
}

fn check_stream(result: Result<Result<()>, JoinError>) -> Result<()> {
    match result {
        Err(error) if error.is_cancelled() => Ok(()),
        other => other?.or_else(|error| {
            let socket_closed = error.downcast_ref::<io::Error>().is_some_and(|error| {
                matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                )
            });
            let h2_reset = error
                .downcast_ref::<h2::Error>()
                .is_some_and(h2::Error::is_reset);
            if socket_closed || h2_reset {
                Ok(())
            } else {
                Err(error)
            }
        }),
    }
}

async fn serve_yamux(
    io: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    origins: Origins,
) -> Result<()> {
    let mut conn =
        yamux::Connection::new(io.compat(), yamux::Config::default(), yamux::Mode::Server);
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            inbound = poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                let Some(stream) = inbound else { return Ok(()) };
                ensure!(streams.len() < 16, "too many fixture Yamux streams");
                streams.spawn(relay(stream?.compat(), origins));
            }
            Some(result) = streams.join_next() => check_stream(result)?,
        }
    }
}

async fn serve_h2mux(io: impl AsyncRead + AsyncWrite + Unpin, origins: Origins) -> Result<()> {
    let mut conn = h2::server::Builder::new()
        .max_concurrent_streams(16)
        .handshake(io)
        .await?;
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            inbound = conn.accept() => {
                let Some(stream) = inbound else { return Ok(()) };
                let (request, reply) = stream?;
                ensure!(
                    request.method() == http::Method::CONNECT
                        && request.uri().authority().is_some_and(|a| a.as_str() == "localhost"),
                    "wrong H2Mux request: {} {}", request.method(), request.uri(),
                );
                streams.spawn(relay_h2(request.into_body(), reply, origins));
            }
            Some(result) = streams.join_next() => check_stream(result)?,
        }
    }
}

async fn relay_h2(
    mut recv: h2::RecvStream,
    mut reply: h2::server::SendResponse<bytes::Bytes>,
    origins: Origins,
) -> Result<()> {
    let (transport, stream) = tokio::io::duplex(PIPE_SIZE);
    let (mut outbound, mut inbound) = tokio::io::split(transport);
    let receive = async {
        while let Some(data) = recv.data().await {
            let data = data?;
            inbound.write_all(&data).await?;
            recv.flow_control().release_capacity(data.len())?;
        }
        inbound.shutdown().await?;
        Ok(())
    };
    let send = async {
        let mut payload = vec![0; PIPE_SIZE];
        // sing-mux's HTTP handler flushes the response with its first body write.
        let mut len = outbound.read(&mut payload).await?;
        let mut sender = reply.send_response(http::Response::new(()), false)?;
        while len != 0 {
            let mut data = bytes::Bytes::copy_from_slice(&payload[..len]);
            while !data.is_empty() {
                sender.reserve_capacity(data.len());
                let capacity = poll_fn(|cx| sender.poll_capacity(cx))
                    .await
                    .context("H2Mux response stream closed")??;
                let count = capacity.min(data.len());
                sender.send_data(data.split_to(count), false)?;
            }
            len = outbound.read(&mut payload).await?;
        }
        sender.send_data(bytes::Bytes::new(), true)?;
        Ok(())
    };
    tokio::try_join!(relay(stream, origins), receive, send)?;
    Ok(())
}
