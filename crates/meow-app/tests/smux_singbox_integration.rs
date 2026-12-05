#[path = "support/sing_mux_peer.rs"]
mod sing_mux_peer;
#[path = "support/sing_mux_vectors.rs"]
mod sing_mux_vectors;
#[path = "support/vless_peer.rs"]
mod vless_peer;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use sing_mux_peer::{Activity, Origins, Protocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinSet;

const TEST_TIMEOUT: Duration = Duration::from_secs(40);
const FAST_PAYLOAD: usize = 16 * 1024;

// Use the app's config parser, routing table and mixed listener on an ephemeral port.
async fn start_meow(
    peer_port: u16,
    protocol: Protocol,
    padding: bool,
) -> (SocketAddr, JoinSet<()>) {
    let yaml = format!(
        r#"
mixed-port: 7890
mode: rule
log-level: warning
ipv6: false
allow-lan: false
dns:
  enable: false
  nameserver: [127.0.0.1]

proxies:
  - name: loopback-vless
    type: vless
    server: 127.0.0.1
    port: {peer_port}
    uuid: {}
    smux:
      enabled: true
      protocol: {}
      padding: {padding}
      max-connections: 1

rules:
  - MATCH,loopback-vless
"#,
        sing_mux_peer::UUID,
        protocol.name(),
    );
    let config = meow_config::load_config_from_str(&yaml)
        .await
        .expect("parse sing-mux config");
    let tunnel = meow_tunnel::Tunnel::new(Arc::clone(&config.dns.resolver));
    tunnel.set_mode(config.general.mode);
    tunnel.update_routing(
        config.proxies,
        config.rules,
        config.sub_rules,
        config.dialer_registry,
    );
    tunnel.spawn_background_tasks();

    let socket = TcpSocket::new_v4().unwrap();
    // Bound loopback buffering so the unread stream fills its SMUX receive queue.
    socket.set_send_buffer_size(64 * 1024).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(16).unwrap();
    let addr = listener.local_addr().unwrap();
    let mixed = meow_listener::MixedListener::new(tunnel, addr, "smux-e2e".to_string());
    let mut task = JoinSet::new();
    task.spawn(async move { mixed.run_on(listener).await.expect("serve mixed listener") });
    (addr, task)
}

async fn with_peer(
    protocol: Protocol,
    padded: bool,
    origins: Origins,
    scenario: impl AsyncFnOnce(SocketAddr, &Activity),
) {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind VLESS fixture");
        let (mixed, _listener_task) =
            start_meow(listener.local_addr().unwrap().port(), protocol, padded).await;
        let activity = Activity::default();
        tokio::select! {
            result = sing_mux_peer::serve(listener, protocol, padded, origins, &activity) => {
                panic!("{protocol:?} fixture ended before the client finished: {result:?}");
            }
            () = scenario(mixed, &activity) => {}
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{protocol:?} loopback scenario timed out after {TEST_TIMEOUT:?}"));
}

async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(proxy).await.expect("connect mixed port");
    socks5_connect_on(stream, target).await
}

async fn socks5_connect_on(mut stream: TcpStream, target: SocketAddr) -> TcpStream {
    stream.set_nodelay(true).unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00], "unexpected SOCKS5 greeting reply");
    let IpAddr::V4(ip) = target.ip() else {
        panic!("fixture target must be IPv4");
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(
        &reply[..2],
        &[0x05, 0x00],
        "SOCKS5 CONNECT failed: {reply:02x?}"
    );
    stream
}

async fn start_echo_server() -> (Origins, JoinSet<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = listener.local_addr().unwrap();
    let mut task = JoinSet::new();
    task.spawn(async move {
        let mut streams = JoinSet::new();
        loop {
            tokio::select! {
                res = listener.accept(), if streams.len() < 16 => {
                    let (stream, _) = res.expect("accept echo client");
                    streams.spawn(async move {
                        stream.set_nodelay(true).unwrap();
                        let (mut read, mut write) = stream.into_split();
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    });
                }
                Some(result) = streams.join_next() => result.expect("echo task"),
            }
        }
    });
    (Origins { echo, slow: None }, task)
}

async fn roundtrip(stream: &mut TcpStream, size: usize) {
    let payload: Vec<_> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
    let mut received = vec![0; size];
    let (mut read, mut write) = stream.split();
    tokio::try_join!(write.write_all(&payload), read.read_exact(&mut received))
        .expect("echo roundtrip I/O");
    assert!(received == payload, "echo corrupted over {size} bytes");
}

#[tokio::test]
async fn large_transfer_survives_smux() {
    let (origins, _echo) = start_echo_server().await;
    with_peer(Protocol::Smux, false, origins, async |mixed, _| {
        let mut stream = socks5_connect(mixed, origins.echo).await;
        roundtrip(&mut stream, 4 * 1024 * 1024).await;
    })
    .await;
}

#[tokio::test]
async fn slow_reader_is_isolated_and_fast_readers_survive() {
    let (mut origins, mut servers) = start_echo_server().await;
    let push = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_target = push.local_addr().unwrap();
    origins.slow = Some(slow_target);

    let start = Arc::new(Notify::new());
    let pushed = Arc::new(Notify::new());
    servers.spawn({
        let (start, pushed) = (Arc::clone(&start), Arc::clone(&pushed));
        async move {
            let (mut stream, _) = push.accept().await.expect("accept slow stream origin");
            start.notified().await;
            let chunk = vec![0x42; 32 * 1024];
            // Cross the stream share while leaving room in the session receive budget.
            for i in 0..64 {
                if stream.write_all(&chunk).await.is_err() {
                    return;
                }
                if i == 7 {
                    pushed.notify_one();
                }
            }
            // Keep the origin open until the client retires the stream.
            std::future::pending::<()>().await;
        }
    });

    with_peer(Protocol::Smux, false, origins, async |mixed, activity| {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let slow = socket.connect(mixed).await.unwrap();
        let _slow = socks5_connect_on(slow, slow_target).await;
        let mut fast = socks5_connect(mixed, origins.echo).await;
        roundtrip(&mut fast, FAST_PAYLOAD).await;

        start.notify_one();
        pushed.notified().await;
        roundtrip(&mut fast, FAST_PAYLOAD).await;
        tokio::time::timeout(Duration::from_secs(12), activity.first_fin.notified())
            .await
            .expect("meow must retire the unread stream with an SMUX FIN");

        roundtrip(&mut fast, FAST_PAYLOAD).await;
        let mut fresh = socks5_connect(mixed, origins.echo).await;
        roundtrip(&mut fresh, FAST_PAYLOAD).await;
    })
    .await;
}

async fn padded_session_round_trips(protocol: Protocol) {
    let (origins, _echo) = start_echo_server().await;
    with_peer(protocol, true, origins, async |mixed, activity| {
        for _ in 0..4 {
            let mut conn = socks5_connect(mixed, origins.echo).await;
            roundtrip(&mut conn, FAST_PAYLOAD).await;
        }
        let mut bulk = socks5_connect(mixed, origins.echo).await;
        roundtrip(&mut bulk, 1024 * 1024).await;
        let mut fresh = socks5_connect(mixed, origins.echo).await;
        roundtrip(&mut fresh, FAST_PAYLOAD).await;
        assert!(
            activity.client_raw.load(Ordering::Relaxed),
            "missing raw client bytes after padding"
        );
        assert!(
            activity.peer_raw.load(Ordering::Relaxed),
            "missing raw peer bytes after padding"
        );
    })
    .await;
}

#[tokio::test]
async fn padded_smux_session_round_trips() {
    padded_session_round_trips(Protocol::Smux).await;
}

#[tokio::test]
async fn padded_yamux_session_round_trips() {
    padded_session_round_trips(Protocol::Yamux).await;
}

#[tokio::test]
async fn padded_h2mux_session_round_trips() {
    padded_session_round_trips(Protocol::H2Mux).await;
}
