//! Private stream entry for desktop capture. The native host owns the
//! transport and supplies the OS peer check. This entry has no YAML listener,
//! HTTP API, or public bind address.

use meow_common::Network;
use meow_tunnel::managed_application::{AuthorizedApplicationTransport, CapturedFlow};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use uuid::Uuid;

const FLOW_V1: [u8; 4] = *b"MAF1";
const MAX_IMAGE_LEN: usize = 128 * 1024;

/// Serve streams accepted from one private IPC endpoint. The verifier must
/// bind each stream to the expected authorized adapter (for example a
/// named-pipe process identity or Unix peer credentials), before any header
/// bytes can be used. Inherited handles can be checked by native ownership.
pub struct ManagedApplicationListener<A> {
    transport: AuthorizedApplicationTransport,
    verify_peer: A,
}

impl<A> ManagedApplicationListener<A> {
    pub fn new(transport: AuthorizedApplicationTransport, verify_peer: A) -> Self {
        Self {
            transport,
            verify_peer,
        }
    }

    /// Runs one accepted stream through header validation and the matching
    /// stream or datagram relay. The embedding owner must bound accepts and
    /// revoke its lease if the authenticated adapter's control channel ends.
    pub async fn serve<S>(&self, mut stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        A: Fn(&S) -> io::Result<()>,
    {
        if !self.transport.is_live() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "inactive capture lease",
            ));
        }
        (self.verify_peer)(&stream)?;
        let (network, flow) = tokio::select! {
            biased;
            () = self.transport.closed() => {
                return Err(io::Error::new(ErrorKind::PermissionDenied, "closed capture lease"));
            }
            header = timeout(crate::DEFAULT_HANDSHAKE_TIMEOUT, read_flow_header(&mut stream)) => header??,
        };
        match network {
            Network::Tcp => self.transport.relay_tcp(flow, stream).await,
            Network::Udp => self.transport.relay_udp(flow, stream).await,
        }
    }
}

/// Write the native flow header. The owner provides the current generation.
/// The adapter must attest the endpoints and image before opening the
/// stream. The header has no bearer credential or authority to log in.
pub async fn write_flow_header(
    stream: &mut (impl AsyncWrite + Unpin),
    network: Network,
    flow: &CapturedFlow,
) -> io::Result<()> {
    let image = flow.image_path.as_deref().unwrap_or_default().as_bytes();
    if image.len() > MAX_IMAGE_LEN
        || flow.image_path.as_ref().is_some_and(String::is_empty)
        || [&flow.source, &flow.destination]
            .iter()
            .any(|addr| matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "capture header out of range",
        ));
    }
    stream.write_all(&FLOW_V1).await?;
    stream.write_all(flow.generation.as_bytes()).await?;
    stream
        .write_u8(match network {
            Network::Tcp => 6,
            Network::Udp => 17,
        })
        .await?;
    write_endpoint(stream, flow.source).await?;
    write_endpoint(stream, flow.destination).await?;
    stream.write_u32(image.len() as u32).await?;
    stream.write_all(image).await?;
    stream.flush().await
}

async fn read_flow_header(
    stream: &mut (impl AsyncRead + Unpin),
) -> io::Result<(Network, CapturedFlow)> {
    let mut version = [0; 4];
    stream.read_exact(&mut version).await?;
    if version != FLOW_V1 {
        return Err(invalid_header());
    }
    let mut generation = [0; 16];
    stream.read_exact(&mut generation).await?;
    let protocol = match stream.read_u8().await? {
        6 => Network::Tcp,
        17 => Network::Udp,
        _ => return Err(invalid_header()),
    };
    let source = read_endpoint(stream).await?;
    let destination = read_endpoint(stream).await?;
    let image_len = stream.read_u32().await? as usize;
    if image_len > MAX_IMAGE_LEN {
        return Err(invalid_header());
    }
    let image_path = if image_len == 0 {
        None
    } else {
        let mut image = vec![0; image_len];
        stream.read_exact(&mut image).await?;
        Some(String::from_utf8(image).map_err(|_| invalid_header())?)
    };
    Ok((
        protocol,
        CapturedFlow {
            generation: Uuid::from_bytes(generation),
            source,
            destination,
            image_path,
        },
    ))
}

async fn write_endpoint(
    stream: &mut (impl AsyncWrite + Unpin),
    addr: SocketAddr,
) -> io::Result<()> {
    match addr {
        SocketAddr::V4(v4) => {
            stream.write_u8(4).await?;
            stream.write_all(&v4.ip().octets()).await?;
        }
        SocketAddr::V6(v6) => {
            stream.write_u8(6).await?;
            stream.write_all(&v6.ip().octets()).await?;
        }
    }
    stream.write_u16(addr.port()).await
}

async fn read_endpoint(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<SocketAddr> {
    let addr = match stream.read_u8().await? {
        4 => {
            let mut octets = [0; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).into()
        }
        6 => {
            let mut octets = [0; 16];
            stream.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).into()
        }
        _ => return Err(invalid_header()),
    };
    Ok(SocketAddr::new(addr, stream.read_u16().await?))
}

fn invalid_header() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid native capture header")
}
