//! Loopback tests for the built-in kcptun SIP003 transport. The peer uses
//! the Rust KCP, crypt, FEC and Snappy layers with its own smux and UoT
//! framing. The Shadowsocks wire case exchanges independently built records.

#[path = "support/kcptun_peer.rs"]
mod kcptun_peer;
#[path = "support/kcptun_ss_wire.rs"]
mod kcptun_ss_wire;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use kcptun_peer::{Peer, Protocol, SS_CIPHER, SS_PASSWORD, TCP_TARGET};
use meow_common::{Metadata, Network, ProxyAdapter};
use meow_proxy::dialer::DirectDialer;
use meow_proxy::mux::smux::Session;
use meow_proxy::ShadowsocksAdapter;
use meow_transport::kcptun::{comp_stream, KcpConfig, KcpStream};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Duration};

fn adapter(port: u16, opts: &str, udp: bool) -> ShadowsocksAdapter {
    ShadowsocksAdapter::new(
        "test-ss-kcptun",
        "127.0.0.1",
        port,
        SS_PASSWORD,
        SS_CIPHER,
        udp,
        Some("kcptun"),
        Some(opts),
        None,
        Arc::new(DirectDialer),
    )
    .expect("adapter with built-in kcptun must construct")
}

fn tcp_target() -> Metadata {
    Metadata {
        network: Network::Tcp,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        dst_port: TCP_TARGET,
        ..Default::default()
    }
}

async fn raw_client(addr: SocketAddr, cfg: &KcpConfig) -> KcpStream {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    socket.connect(addr).await.unwrap();
    KcpStream::connect(Box::new(socket), rand::random(), cfg).expect("kcp connect")
}

async fn echo(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), payload: &[u8]) {
    stream.write_all(payload).await.expect("write");
    stream.flush().await.expect("flush");
    let mut received = vec![0u8; payload.len()];
    stream.read_exact(&mut received).await.expect("read echo");
    assert_eq!(&received, payload);
}

async fn tcp_echo_round_trips(config: KcpConfig, opts: &str) {
    let mut peer = Peer::start(config, Protocol::Shadowsocks).await;
    let adapter = adapter(peer.addr().port(), opts, false);
    peer.check(async {
        let mut conn = adapter.dial_tcp(&tcp_target()).await.expect("dial_tcp");
        for round in 0..3 {
            let payload = format!("kcptun echo round {round} - {}", "x".repeat(900));
            echo(&mut conn, payload.as_bytes()).await;
        }
    })
    .await;
}

#[tokio::test]
async fn kcptun_tcp_echo_aes_snappy_fec() {
    tcp_echo_round_trips(KcpConfig::default(), "conn=1").await;
}

#[tokio::test]
async fn kcptun_shadowsocks_matches_pinned_aead_records() {
    let mut peer = Peer::start(KcpConfig::default(), Protocol::ShadowsocksWire).await;
    let adapter = adapter(peer.addr().port(), "conn=1", false);
    peer.check(async {
        let mut conn = adapter.dial_tcp(&tcp_target()).await.expect("dial_tcp");
        for (request, reply) in kcptun_ss_wire::EXCHANGES {
            conn.write_all(request).await.expect("write request");
            conn.flush().await.expect("flush request");
            let mut received = vec![0; reply.len()];
            conn.read_exact(&mut received)
                .await
                .expect("read pinned reply");
            assert_eq!(received, reply);
        }
    })
    .await;
}

#[tokio::test]
async fn kcptun_tcp_echo_salsa20_nocomp_asymmetric_fec() {
    // FillDefaults maps the client zeros to 10+3. The peer sends bare KCP
    // packets and still decodes the client's FEC-wrapped packets.
    let server = KcpConfig {
        crypt: "salsa20".into(),
        no_comp: true,
        data_shard: 0,
        parity_shard: 0,
        ..KcpConfig::default()
    };
    tcp_echo_round_trips(
        server,
        "crypt=salsa20;nocomp=true;datashard=0;parityshard=0",
    )
    .await;
}

#[tokio::test]
async fn kcptun_tcp_echo_aes128gcm() {
    let config = KcpConfig {
        crypt: "aes-128-gcm".into(),
        ..KcpConfig::default()
    };
    tcp_echo_round_trips(config, "crypt=aes-128-gcm").await;
}

#[tokio::test]
async fn kcptun_udp_over_tcp_round_trip() {
    let mut peer = Peer::start(KcpConfig::default(), Protocol::Shadowsocks).await;
    let adapter = adapter(peer.addr().port(), "conn=1", true);
    assert!(adapter.support_udp(), "kcptun must advertise UDP via UoT");

    peer.check(async {
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 5353));
        let metadata = Metadata {
            network: Network::Udp,
            host: target.ip().to_string().into(),
            dst_ip: Some(target.ip()),
            dst_port: target.port(),
            ..Default::default()
        };
        let conn = adapter
            .dial_udp(&metadata)
            .await
            .expect("open the UoT stream");

        let payloads: [(SocketAddr, &[u8]); 2] = [
            (target, b"kcptun uot datagram \x00\xff payload"),
            ("[::1]:5354".parse().unwrap(), b"second datagram"),
        ];
        for (addr, payload) in payloads {
            assert_eq!(
                conn.write_packet(payload, &addr)
                    .await
                    .expect("write packet"),
                payload.len()
            );
        }
        let mut buf = [0u8; 2048];
        for (addr, payload) in payloads {
            let (n, from) = conn.read_packet(&mut buf).await.expect("read packet");
            assert_eq!(&buf[..n], payload);
            assert_eq!(from, addr);
        }
    })
    .await;
}

#[tokio::test]
async fn kcptun_raw_kcp_stream_echo() {
    let cfg = KcpConfig::default();
    let mut peer = Peer::start(cfg.clone(), Protocol::Raw).await;
    let addr = peer.addr();
    peer.check(async {
        let mut stream = raw_client(addr, &cfg).await;
        echo(&mut stream, &b"raw kcp wire probe".repeat(30)).await;
    })
    .await;
}

#[tokio::test]
async fn kcptun_raw_snappy_stream_echo() {
    let cfg = KcpConfig::default();
    let mut peer = Peer::start(cfg.clone(), Protocol::Snappy).await;
    let addr = peer.addr();
    peer.check(async {
        let mut stream = comp_stream(raw_client(addr, &cfg).await);
        // Over 64 KiB forces multiple Snappy chunks in both directions.
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        echo(&mut stream, &payload).await;
    })
    .await;
}

#[tokio::test]
async fn kcptun_raw_kcp_all_crypts_echo() {
    for crypt in [
        "aes",
        "aes-256",
        "aes-128",
        "aes-192",
        "aes-128-gcm",
        "salsa20",
        "blowfish",
        "twofish",
        "cast5",
        "3des",
        "xtea",
        "tea",
        "xor",
        "none",
        "null",
    ] {
        let cfg = KcpConfig {
            crypt: crypt.into(),
            data_shard: 0,
            parity_shard: 0,
            ..KcpConfig::default()
        };
        let mut peer = Peer::start(cfg.clone(), Protocol::Raw).await;
        let addr = peer.addr();
        peer.check(async {
            let mut stream = raw_client(addr, &cfg).await;
            let payload = format!("crypt {crypt} probe ").into_bytes().repeat(20);
            echo(&mut stream, &payload).await;
        })
        .await;
    }
}

#[tokio::test]
async fn kcptun_raw_smux_stream_echo() {
    let cfg = KcpConfig::default();
    let mut peer = Peer::start(cfg.clone(), Protocol::Smux).await;
    let addr = peer.addr();
    peer.check(async {
        let session = Arc::new(
            Session::client_kcptun(
                Box::new(comp_stream(raw_client(addr, &cfg).await)),
                cfg.stream_buf as usize,
                Duration::from_secs(u64::from(cfg.keep_alive)),
                Duration::from_secs(30),
                cfg.frame_size as usize,
                cfg.smux_buf as usize,
            )
            .expect("smux session"),
        );
        let mut a = session.open_stream().await.expect("open stream A");
        let mut b = session.open_stream().await.expect("open stream B");
        let payload_a = b"raw smux wire probe A".repeat(20);
        let payload_b = b"raw smux wire probe B".repeat(30);
        tokio::join!(echo(&mut a, &payload_a), echo(&mut b, &payload_b));
        a.shutdown().await.expect("finish stream A");
        let mut byte = [0; 1];
        let n = timeout(Duration::from_secs(5), a.read(&mut byte))
            .await
            .expect("peer did not return FIN for stream A")
            .expect("read stream A after FIN");
        assert_eq!(n, 0, "peer FIN must end stream A");
        echo(&mut b, b"stream B stays open").await;
    })
    .await;
}

#[tokio::test]
async fn kcptun_tcp_echo_tiny_sndwnd() {
    let mut peer = Peer::start(KcpConfig::default(), Protocol::Shadowsocks).await;
    let adapter = adapter(peer.addr().port(), "conn=1;sndwnd=2", false);
    peer.check(async {
        let conn = adapter.dial_tcp(&tcp_target()).await.expect("dial_tcp");
        let (mut reader, mut writer) = tokio::io::split(conn);
        // Incompressible data forces enough KCP segments to exercise window slides.
        // Stay below tokio-snappy 0.2.0's 64 KiB decode-buffer boundary, where
        // a partially drained chunk can wait for a subsequent wire chunk.
        let mut payload = vec![0; 48 * 1024];
        StdRng::seed_from_u64(533).fill_bytes(&mut payload);
        let mut received = vec![0u8; payload.len()];
        tokio::try_join!(
            async {
                for chunk in payload.chunks(4096) {
                    writer.write_all(chunk).await?;
                }
                writer.flush().await
            },
            reader.read_exact(&mut received),
        )
        .expect("48 KiB echo with a two-segment send window");
        assert_eq!(received, payload);
    })
    .await;
}
