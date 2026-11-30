use std::net::SocketAddr;

use anyhow::{bail, ensure, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, PartialEq, Eq)]
pub enum Destination {
    Tcp(SocketAddr),
    SingMux,
}

pub const ACCEPT: &[u8; 2] = b"\x00\x00";

pub async fn read_request(
    stream: &mut (impl AsyncRead + Unpin),
    uuid: &[u8; 16],
) -> Result<Destination> {
    let mut header = [0; 22];
    stream
        .read_exact(&mut header)
        .await
        .context("VLESS header")?;
    ensure!(header[0] == 0, "VLESS version byte was {}", header[0]);
    ensure!(&header[1..17] == uuid, "VLESS UUID mismatch");
    ensure!(
        header[17..19] == [0, 1],
        "expected VLESS TCP without addons"
    );
    let port = u16::from_be_bytes([header[19], header[20]]);
    match header[21] {
        1 => {
            let mut ip = [0; 4];
            stream.read_exact(&mut ip).await.context("VLESS IPv4")?;
            Ok(Destination::Tcp((ip, port).into()))
        }
        2 => {
            const DOMAIN: &[u8; 21] = b"\x14sp.mux.sing-box.arpa";
            let mut name = [0; DOMAIN.len()];
            ensure!(port == 444, "unexpected VLESS domain port {port}");
            stream
                .read_exact(&mut name)
                .await
                .context("VLESS mux domain")?;
            ensure!(&name == DOMAIN, "wrong VLESS mux destination: {name:02x?}");
            Ok(Destination::SingMux)
        }
        address_type => bail!("unexpected VLESS address type {address_type}"),
    }
}
