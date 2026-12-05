#![cfg(feature = "ss-v2ray-plugin")]
//! The server fixture accepts WebSocket or TLS WebSocket, validates Mux.Cool
//! wire records, then relays through a Shadowsocks server to a local echo.

#[path = "support/v2ray_peer.rs"]
mod v2ray_peer;

use meow_common::{Metadata, Network, ProxyAdapter, ProxyConn};
use meow_proxy::dialer::DirectDialer;
use meow_proxy::ShadowsocksAdapter;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::{timeout, Duration};
use v2ray_peer::Wire;

const TIMEOUT: Duration = Duration::from_secs(10);

async fn start_echo(half_close: bool) -> (SocketAddr, JoinSet<io::Result<()>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut echo = JoinSet::new();
    echo.spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        if half_close {
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await?;
            stream.write_all(&data).await?;
            return stream.shutdown().await;
        }
        let (mut receive, mut send) = stream.split();
        tokio::io::copy(&mut receive, &mut send).await?;
        send.shutdown().await
    });
    (addr, echo)
}

async fn dial(port: u16, target: SocketAddr, opts: &str) -> Box<dyn ProxyConn> {
    let adapter = ShadowsocksAdapter::new(
        "v2ray-loopback",
        "127.0.0.1",
        port,
        v2ray_peer::PASSWORD,
        v2ray_peer::CIPHER,
        false,
        Some("v2ray-plugin"),
        Some(opts),
        None,
        Arc::new(DirectDialer),
    )
    .unwrap();
    let metadata = Metadata {
        network: Network::Tcp,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        dst_port: target.port(),
        ..Default::default()
    };
    timeout(TIMEOUT, adapter.dial_tcp(&metadata))
        .await
        .expect("dial_tcp timed out")
        .expect("dial_tcp failed")
}

async fn run_roundtrip(wire: Wire, tls: bool, opts: &str) {
    let (target, _echo) = start_echo(false).await;
    let (port, _peer) = v2ray_peer::start(target, wire, tls).await;
    let mut conn = dial(port, target, opts).await;
    timeout(TIMEOUT, async {
        for payload in [&b"hello v2ray-plugin"[..], b"round two payload"] {
            conn.write_all(payload).await.unwrap();
            conn.flush().await.unwrap();
            let mut bytes = vec![0u8; payload.len()];
            conn.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, payload);
        }
    })
    .await
    .expect("round trip timed out");
}

#[tokio::test]
async fn mux_default_server_websocket() {
    run_roundtrip(Wire::Mux, false, "mode=websocket;host=example.com;path=/ws").await;
}

#[tokio::test]
async fn mux_default_server_tls_websocket() {
    run_roundtrip(
        Wire::Mux,
        true,
        "mode=websocket;tls;mux=true;host=example.com;path=/ws;skip-cert-verify=true",
    )
    .await;
}

#[tokio::test]
async fn mux_default_server_bulk_transfer() {
    let (target, _echo) = start_echo(false).await;
    let (port, _peer) = v2ray_peer::start(target, Wire::Mux, false).await;
    let conn = dial(port, target, "host=example.com;path=/ws").await;
    let data: Vec<u8> = (0..1024 * 1024).map(|i: u32| (i % 251) as u8).collect();
    let (mut receive, mut send) = tokio::io::split(conn);
    let transmit = async {
        // The first Shadowsocks write fits in one AEAD chunk.
        let (first, rest) = data.split_at(1024);
        send.write_all(first).await?;
        send.write_all(rest).await?;
        send.flush().await
    };
    let mut reply = vec![0u8; data.len()];
    timeout(TIMEOUT, async {
        tokio::try_join!(transmit, receive.read_exact(&mut reply))
    })
    .await
    .expect("bulk echo timed out")
    .unwrap();
    assert!(reply == data, "bulk echo mismatch");
}

#[tokio::test]
async fn mux_default_server_half_close_keeps_the_reply() {
    let (target, mut echo) = start_echo(true).await;
    let (port, mut peer) = v2ray_peer::start(target, Wire::Mux, false).await;
    let mut conn = dial(port, target, "host=example.com;path=/ws").await;
    let payload = b"reply after my FIN";
    let mut reply = Vec::new();
    timeout(TIMEOUT, async {
        conn.write_all(payload).await.unwrap();
        conn.shutdown().await.unwrap();
        conn.read_to_end(&mut reply).await.unwrap();
        peer.join_next().await.unwrap().unwrap().unwrap();
        echo.join_next().await.unwrap().unwrap().unwrap();
    })
    .await
    .expect("half-close reply timed out");
    assert_eq!(reply, payload);
}

#[tokio::test]
async fn raw_mux0_server_websocket() {
    run_roundtrip(
        Wire::Raw,
        false,
        "mode=websocket;mux=0;host=example.com;path=/ws",
    )
    .await;
}

#[tokio::test]
async fn raw_mux0_server_tls_websocket() {
    run_roundtrip(
        Wire::Raw,
        true,
        "mode=websocket;tls;mux=false;host=example.com;path=/ws;skip-cert-verify=true",
    )
    .await;
}

#[tokio::test]
async fn raw_client_gets_nothing_from_a_default_server() {
    let (target, _echo) = start_echo(false).await;
    let (port, mut peer) = v2ray_peer::start(target, Wire::Mux, false).await;
    let mut conn = dial(port, target, "mux=0;host=example.com;path=/ws").await;
    conn.write_all(b"never echoed").await.unwrap();
    conn.flush().await.unwrap();
    let error = timeout(TIMEOUT, peer.join_next())
        .await
        .expect("peer did not reject the raw stream")
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.to_string(), "invalid Mux.Cool frame");
    assert!(!matches!(timeout(TIMEOUT, conn.read_u8()).await, Ok(Ok(_))));
}
