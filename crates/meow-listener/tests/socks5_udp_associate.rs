//! Integration test: SOCKS5 inbound UDP ASSOCIATE round-trip.
//!
//!   client ──SOCKS5 UDP ASSOCIATE──► handle_socks5 ──DIRECT──► UDP echo server
//!
//! Drives the full `handle_socks5` UDP path: handshake → associate reply → a
//! wrapped datagram is relayed to a real UDP echo server and the echoed reply
//! flows back (unwrapped) to the client.
#![cfg(feature = "listener-socks5")]

mod common;

use common::direct_tunnel;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{rdata::A, RData, Record};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use meow_common::conn_notes::{ConnectionDns, ConnectionOutcome};
use meow_common::{DnsMode, Network};
use meow_dns::{HostEntry, Resolver};
use meow_trie::DomainTrie;
use meow_tunnel::Tunnel;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{timeout, Duration};

/// Spawn a UDP echo server: echoes each datagram back to its sender.
async fn spawn_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            if sock.send_to(&buf[..n], peer).await.is_err() {
                break;
            }
        }
    });
    addr
}

/// Wrap `data` for `target` in a SOCKS5 UDP request header (IPv4).
fn wrap(target: SocketAddr, data: &[u8]) -> Vec<u8> {
    let std::net::IpAddr::V4(ip) = target.ip() else {
        panic!("ipv4 only in test");
    };
    let mut v = vec![0, 0, 0, 0x01]; // RSV(2) FRAG(1) ATYP=v4
    v.extend_from_slice(&ip.octets());
    v.extend_from_slice(&target.port().to_be_bytes());
    v.extend_from_slice(data);
    v
}

/// Parse a SOCKS5 UDP reply (IPv4) → (src, data).
fn unwrap_reply(buf: &[u8]) -> (SocketAddr, &[u8]) {
    assert_eq!(buf[2], 0, "FRAG must be 0");
    assert_eq!(buf[3], 0x01, "expected v4 reply");
    let ip = std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
    let port = u16::from_be_bytes([buf[8], buf[9]]);
    (SocketAddr::from((ip, port)), &buf[10..])
}

async fn start_association(tunnel: Tunnel) -> (TcpStream, tokio::task::JoinHandle<()>, SocketAddr) {
    // Loopback TCP pair feeding handle_socks5.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_addr = listener.local_addr().unwrap();
    let (accept_res, connect_res) = tokio::join!(listener.accept(), TcpStream::connect(ctrl_addr));
    let (server_stream, client_peer) = accept_res.unwrap();
    let mut client = connect_res.unwrap();

    let association = tokio::spawn(async move {
        meow_listener::socks5::handle_socks5(
            &tunnel,
            server_stream,
            client_peer,
            None,
            None,
            "socks-in",
            ctrl_addr.port(),
            None,
            None,
        )
        .await;
    });

    // Handshake: greeting → NoAuth.
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet = [0u8; 2];
    client.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [0x05, 0x00]);

    // UDP ASSOCIATE request (advertised source 0.0.0.0:0).
    client
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    // Reply: VER REP RSV ATYP(v4) BND.ADDR(4) BND.PORT(2).
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00, "associate must succeed");
    let relay = SocketAddr::from((
        std::net::Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    (client, association, relay)
}

#[tokio::test]
async fn socks5_udp_associate_relays_to_echo_server() {
    let echo_addr = spawn_udp_echo().await;
    let tunnel = direct_tunnel();
    tunnel.set_connection_notes(true);
    let stats = Arc::clone(tunnel.statistics());
    let (client, association, relay) = start_association(tunnel).await;

    // Send a wrapped datagram targeting the echo server.
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(&wrap(echo_addr, b"ping"), relay).await.unwrap();

    // Receive the echoed reply, unwrap, and verify.
    let mut rbuf = [0u8; 2048];
    let (n, _from) = timeout(Duration::from_secs(2), udp.recv_from(&mut rbuf))
        .await
        .expect("relay reply timed out")
        .unwrap();
    let (src, data) = unwrap_reply(&rbuf[..n]);
    assert_eq!(data, b"ping");
    assert_eq!(src, echo_addr, "reply source must be the echo server");

    // Keep `client` alive until here so the association stays open.
    let active = stats.active_connections();
    assert_eq!(active.len(), 1);
    let active = &active[0];
    assert_eq!(active.metadata.network, Network::Udp);
    assert_eq!(active.counters.upload_bytes(), 4);
    assert_eq!(active.counters.download_bytes(), 4);
    assert!(stats.recently_closed().is_empty());
    drop(client);
    timeout(Duration::from_secs(2), association)
        .await
        .expect("association closes when the TCP control stream ends")
        .unwrap();
    let closed = timeout(Duration::from_secs(2), async {
        loop {
            let closed = stats.recently_closed();
            if !closed.is_empty() {
                break closed;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("closed UDP relay in history");
    assert_eq!(closed.len(), 1);
    let info = &closed[0].info;
    assert_eq!(stats.active_connection_count(), 0);
    assert_eq!(info.id, active.id);
    assert_eq!(info.metadata.network, Network::Udp);
    assert_eq!(info.metadata.dst_ip, Some(echo_addr.ip()));
    assert_eq!(info.metadata.dst_port, echo_addr.port());
    assert_eq!(info.counters.upload_bytes(), 4);
    assert_eq!(info.counters.download_bytes(), 4);
}

const ALIAS: &str = "recorded.test";

async fn send_udp_with_gated_dns(
    port: u16,
    recording: bool,
) -> (
    Tunnel,
    TcpStream,
    tokio::task::JoinHandle<()>,
    UdpSocket,
    UdpSocket,
    Message,
    SocketAddr,
) {
    let tunnel = direct_tunnel();
    let nameserver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut hosts = DomainTrie::new();
    hosts.insert(ALIAS, HostEntry::Alias("origin.test".into()));
    tunnel.set_resolver(
        Arc::new(Resolver::new(
            vec![nameserver.local_addr().unwrap()],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            false,
        )),
        true,
    );
    tunnel.set_connection_notes(recording);
    let (client, association, relay) = start_association(tunnel.clone()).await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut datagram = vec![0, 0, 0, 3, u8::try_from(ALIAS.len()).unwrap()];
    datagram.extend_from_slice(ALIAS.as_bytes());
    datagram.extend_from_slice(&port.to_be_bytes());
    datagram.extend_from_slice(b"test");
    udp.send_to(&datagram, relay).await.unwrap();
    let mut buf = [0u8; 512];
    let (len, peer) = timeout(Duration::from_secs(2), nameserver.recv_from(&mut buf))
        .await
        .expect("the SOCKS5 flow started its hosts lookup")
        .unwrap();
    let request = Message::from_bytes(&buf[..len]).unwrap();
    assert_eq!(request.queries[0].name.to_string(), "origin.test.");
    (tunnel, client, association, udp, nameserver, request, peer)
}

async fn reply_to_dns(
    nameserver: &UdpSocket,
    request: Message,
    peer: SocketAddr,
    answer: Option<Ipv4Addr>,
) {
    let query = request.queries.into_iter().next().unwrap();
    let mut response = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
    response.add_query(query.clone());
    if let Some(ip) = answer {
        response.add_answer(Record::from_rdata(query.name, 60, RData::A(A(ip))));
    } else {
        response.metadata.response_code = ResponseCode::NXDomain;
    }
    nameserver
        .send_to(&response.to_bytes().unwrap(), peer)
        .await
        .unwrap();
}

#[tokio::test]
async fn socks5_udp_diagnostics_preserve_the_admitted_epoch() {
    let echo = spawn_udp_echo().await;
    for was_recording in [true, false] {
        let (tunnel, client, association, udp, nameserver, request, peer) =
            send_udp_with_gated_dns(echo.port(), was_recording).await;
        tunnel.set_connection_notes(false);
        tunnel.set_connection_notes(true);
        reply_to_dns(&nameserver, request, peer, Some(Ipv4Addr::LOCALHOST)).await;

        let mut buf = [0u8; 128];
        let (n, _) = timeout(Duration::from_secs(2), udp.recv_from(&mut buf))
            .await
            .expect("the admitted flow still relays after policy changes")
            .unwrap();
        assert!(buf[..n].ends_with(b"test"));
        let stats = tunnel.statistics();
        let active = stats.active_connections();
        assert_eq!(active.len(), 1);
        let detail = stats.connection_detail(active[0].id).unwrap();
        assert!(
            detail.diagnostic.is_none(),
            "old flow appeared in the new epoch"
        );
        drop(client);
        timeout(Duration::from_secs(2), association)
            .await
            .unwrap()
            .unwrap();
        assert!(stats.recently_closed().is_empty());
    }
}

#[tokio::test]
async fn socks5_udp_diagnostics_retain_pre_dial_dns_failure() {
    let (tunnel, _client, _association, _udp, nameserver, request, peer) =
        send_udp_with_gated_dns(40000, true).await;
    reply_to_dns(&nameserver, request, peer, None).await;
    let stats = tunnel.statistics();
    let closed = timeout(Duration::from_secs(2), async {
        loop {
            if let Some(detail) = stats.recently_closed().into_iter().next() {
                break detail;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the pre-dial DNS failure reached history");
    let diagnostic = closed.diagnostic.unwrap();
    assert!(matches!(diagnostic.outcome, ConnectionOutcome::RouteFailed));
    assert!(matches!(diagnostic.dns, Some(ConnectionDns::NoAnswer)));
    assert_eq!(closed.info.metadata.host.as_str(), ALIAS);
    assert!(diagnostic.outbound.is_none());
    assert_eq!(stats.active_connection_count(), 0);
}
