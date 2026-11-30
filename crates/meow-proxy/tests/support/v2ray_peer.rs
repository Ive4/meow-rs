use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use rustls::pki_types::PrivatePkcs8KeyDer;
use shadowsocks::config::{ServerConfig, ServerType};
use shadowsocks::context::Context;
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::tcprelay::ProxyServerStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::{handshake::server::Request, Message};

pub const PASSWORD: &str = "test-password-1234";
pub const CIPHER: &str = "aes-256-gcm";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    Mux,
    Raw,
}

pub async fn start(target: SocketAddr, wire: Wire, tls: bool) -> (u16, JoinSet<io::Result<()>>) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut peer = JoinSet::new();
    peer.spawn(async move {
        let (socket, _) = listener.accept().await?;
        if tls {
            let stream = tls_acceptor().accept(socket).await?;
            serve(stream, target, wire).await
        } else {
            serve(socket, target, wire).await
        }
    });
    (port, peer)
}

fn tls_acceptor() -> TlsAcceptor {
    let certificate = rcgen::generate_simple_self_signed(vec!["example.com".to_owned()]).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.cert.der().clone()],
        PrivatePkcs8KeyDer::from(certificate.key_pair.serialize_der()).into(),
    )
    .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    target: SocketAddr,
    wire: Wire,
) -> io::Result<()> {
    #[allow(
        clippy::result_large_err,
        reason = "Tungstenite fixes the callback error type"
    )]
    let check_request = |request: &Request, response| {
        assert_eq!(request.uri().path(), "/ws");
        assert_eq!(request.headers()["host"], "example.com");
        Ok(response)
    };
    let ws = tokio_tungstenite::accept_hdr_async(stream, check_request)
        .await
        .map_err(io::Error::other)?;
    let (mut send, mut receive) = ws.split();
    let (framing, ss) = tokio::io::duplex(64 * 1024);
    let (mut from_ss, mut to_ss) = tokio::io::split(framing);

    let ingress = async {
        let mut opened = false;
        while let Some(frame) = receive.next().await {
            match frame.map_err(io::Error::other)? {
                Message::Binary(bytes) => match wire {
                    Wire::Raw => to_ss.write_all(&bytes).await?,
                    Wire::Mux => match mux_payload(&bytes, &mut opened)? {
                        Some(data) => to_ss.write_all(data).await?,
                        None => break,
                    },
                },
                Message::Close(_) => break,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected WS message",
                    ))
                }
            }
        }
        to_ss.shutdown().await
    };
    let egress = async {
        let mut buffer = [0; 8192];
        loop {
            let len = from_ss.read(&mut buffer).await?;
            if len == 0 {
                if wire == Wire::Mux {
                    send.send(Message::Binary(vec![0, 4, 0, 1, 3, 0].into()))
                        .await
                        .map_err(io::Error::other)?;
                }
                return Ok(());
            }
            let bytes = &buffer[..len];
            let payload = match wire {
                Wire::Raw => bytes.to_vec(),
                Wire::Mux => {
                    let mut packet = vec![0, 4, 0, 1, 2, 1];
                    packet.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
                    packet.extend_from_slice(bytes);
                    packet
                }
            };
            send.send(Message::Binary(payload.into()))
                .await
                .map_err(io::Error::other)?;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(ingress, egress, relay(ss, target))?;
        Ok(())
    })
    .await?
}

// The upstream frame.go at v2ray-core v4.38.3 defines these headers. The
// built-in client emits one record per message and opens TCP 127.0.0.1:0.
fn mux_payload<'a>(frame: &'a [u8], opened: &mut bool) -> io::Result<Option<&'a [u8]>> {
    const NEW: &[u8] = &[0, 12, 0, 1, 1, 1, 1, 0, 0, 1, 127, 0, 0, 1];
    const KEEP: &[u8] = &[0, 4, 0, 1, 2, 1];
    const END: &[u8] = &[0, 4, 0, 1, 3, 0];
    if *opened && frame == END {
        return Ok(None);
    }
    let header = if *opened { KEEP } else { NEW };
    if let Some(([high, low], data)) = frame
        .strip_prefix(header)
        .and_then(<[u8]>::split_first_chunk)
    {
        if data.len() == usize::from(u16::from_be_bytes([*high, *low])) && data.len() <= 8192 {
            *opened = true;
            return Ok(Some(data));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Mux.Cool frame",
    ))
}

async fn relay(stream: DuplexStream, target: SocketAddr) -> io::Result<()> {
    let config =
        ServerConfig::new(target, PASSWORD, CIPHER.parse().unwrap()).map_err(io::Error::other)?;
    let context = Context::new_shared(ServerType::Server);
    let mut ss = ProxyServerStream::from_stream(context, stream, config.method(), config.key());
    let address = ss.handshake().await?;
    assert_eq!(address, Address::SocketAddress(target));
    let mut echo = TcpStream::connect(target).await?;
    tokio::io::copy_bidirectional(&mut ss, &mut echo).await?;
    Ok(())
}
