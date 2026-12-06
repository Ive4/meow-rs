#![cfg(feature = "mieru")]

#[path = "support/outbound_loopback.rs"]
mod loopback;

use loopback::{
    echo_origins, socks_request, spawn, spawn_command, tcp_port, tcp_roundtrip, udp_port,
    udp_roundtrip, DEADLINE,
};
use meow_common::Metadata;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::timeout;

const PASSWORD: &str = "mieru-loopback-password";

fn outbound(mixed: u16, endpoint: &str, transport: &str, options: &str) -> String {
    format!(
        "strict: true
allow-lan: false
mode: rule
log-level: debug
mixed-port: {mixed}
proxies:
  - name: mieru-loopback
    type: mieru
    server: 127.0.0.1
    {endpoint}
    transport: {transport}
    username: meow-loopback
    password: '{PASSWORD}'
{options}
rules: ['MATCH,mieru-loopback']
"
    )
}

#[tokio::test]
async fn mieru_loads_transport_and_session_options() {
    for (endpoint, transport, options, udp) in [
        ("port: 1", "TCP", "", false),
        (
            "port-range: '8001-8003'",
            "UDP",
            "    udp: true\n    multiplexing: MULTIPLEXING_MIDDLE\n    handshake-mode: HANDSHAKE_NO_WAIT",
            true,
        ),
        (
            "port: 1",
            "TCP",
            "    udp: true\n    multiplexing: MULTIPLEXING_HIGH\n    handshake-mode: HANDSHAKE_STANDARD",
            true,
        ),
    ] {
        let config = meow_config::load_config_from_str(&outbound(0, endpoint, transport, options))
            .await
            .unwrap_or_else(|error| panic!("Mieru configuration: {error:#}"));
        let adapter = &config.proxies["mieru-loopback"];
        assert_eq!(adapter.adapter_type().to_string(), "Mieru");
        assert_eq!(adapter.support_udp(), udp);
    }
}

#[tokio::test]
async fn mieru_rejects_invalid_configuration_before_dialing() {
    for (yaml, field) in [
        (outbound(0, "port: 1", "QUIC", ""), "transport"),
        (outbound(0, "port-range: '5-4'", "UDP", ""), "port-range"),
        (
            outbound(0, "port: 1\n    port-range: '1-2'", "TCP", ""),
            "port-range",
        ),
        (outbound(0, "port: 65536", "TCP", ""), "port"),
        (
            outbound(0, "port: 1", "TCP", "    multiplexing: INVALID"),
            "multiplexing",
        ),
        (
            outbound(0, "port: 1", "TCP", "    handshake-mode: INVALID"),
            "handshake-mode",
        ),
        (
            outbound(0, "port: 1", "TCP", "    traffic-pattern: 'invalid!'"),
            "traffic-pattern",
        ),
        (
            outbound(0, "port: 1", "UDP", "").replace(PASSWORD, ""),
            "password",
        ),
    ] {
        let Err(error) = meow_config::load_config_from_str(&yaml).await else {
            panic!("Mieru accepted invalid {field}");
        };
        let message = format!("{error:#}");
        assert!(message.contains(field), "expected {field}: {message}");
        assert!(!message.contains(PASSWORD));
    }
}

#[tokio::test]
#[ignore = "requires the v3.39.0 loopback file named by MEOW_TEST_MIERU_PEER_EXE"]
async fn mieru_forwards_tcp_and_udp_over_both_transports() {
    let executable =
        std::env::var_os("MEOW_TEST_MIERU_PEER_EXE").expect("MEOW_TEST_MIERU_PEER_EXE");
    let remote = tempfile::tempdir().unwrap();
    let port = udp_port();
    let readiness = tcp_port();
    let mut command = Command::new(executable);
    command
        .arg("-port")
        .arg(port.to_string())
        .arg("-ready")
        .arg(readiness.to_string())
        .arg("-dir")
        .arg(remote.path());
    let _peer = spawn_command(command, remote.path(), readiness).await;
    let binary = Path::new(env!("CARGO_BIN_EXE_meow"));
    let (tcp, udp, accepted, datagrams) = echo_origins().await;
    let tcp_underlays = || {
        std::fs::read_to_string(remote.path().join("underlays.log"))
            .unwrap()
            .lines()
            .count()
    };

    for (transport, endpoint, mode, multiplexing) in [
        (
            "TCP",
            format!("port: {port}"),
            "HANDSHAKE_STANDARD",
            "MULTIPLEXING_LOW",
        ),
        (
            "UDP",
            format!("port-range: '{port}-{port}'"),
            "HANDSHAKE_NO_WAIT",
            "MULTIPLEXING_OFF",
        ),
    ] {
        let home = tempfile::tempdir().unwrap();
        let mixed = tcp_port();
        let conf = outbound(
            mixed,
            &endpoint,
            transport,
            &format!("    udp: true\n    handshake-mode: {mode}\n    multiplexing: {multiplexing}"),
        );
        let before = tcp_underlays();
        let _meow = spawn(binary, home.path(), &conf, mixed).await;
        let result = timeout(DEADLINE, async {
            tokio::try_join!(
                tcp_roundtrip(mixed, tcp, false),
                tcp_roundtrip(mixed, tcp, false),
            )
        })
        .await;
        assert!(
            matches!(result, Ok(Ok(_))),
            "Mieru {transport} must relay TCP: {result:?}\n{}\n{}",
            std::fs::read_to_string(home.path().join("process.log")).unwrap_or_default(),
            std::fs::read_to_string(remote.path().join("process.log")).unwrap_or_default()
        );
        for size in [310, 3600] {
            timeout(DEADLINE, udp_roundtrip(mixed, udp, size))
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "Mieru {transport} UDP echo timed out with {size} bytes\n{}\n{}",
                        std::fs::read_to_string(home.path().join("process.log"))
                            .unwrap_or_default(),
                        std::fs::read_to_string(remote.path().join("process.log"))
                            .unwrap_or_default()
                    )
                });
        }
        let added = tcp_underlays() - before;
        match transport {
            "TCP" => assert_eq!(added, 1, "the channels share the TCP underlay"),
            "UDP" => assert_eq!(added, 0, "UDP transport never opens a TCP underlay"),
            _ => unreachable!(),
        }
    }
    assert_eq!(accepted.load(Ordering::Relaxed), 4);
    assert_eq!(datagrams.load(Ordering::Relaxed), 12);

    for transport in ["TCP", "UDP"] {
        let home = tempfile::tempdir().unwrap();
        let mixed = tcp_port();
        let yaml = outbound(mixed, &format!("port: {port}"), transport, "")
            .replace(PASSWORD, "wrong-password-fixture");
        let _meow = spawn(binary, home.path(), &yaml, mixed).await;
        timeout(Duration::from_secs(16), async {
            let (mut stream, reply) = socks_request(mixed, 1, tcp).await;
            if reply[1] == 0 {
                let _ = stream.write_all(b"rejected authentication probe").await;
                assert!(matches!(stream.read(&mut [0; 64]).await, Ok(0) | Err(_)));
            }
        })
        .await
        .unwrap_or_else(|_| panic!("wrong Mieru password kept the {transport} flow open"));
        assert_eq!(accepted.load(Ordering::Relaxed), 4);
    }

    let config = meow_config::load_config_from_str(&outbound(
        0,
        &format!("port: {port}"),
        "TCP",
        "    multiplexing: MULTIPLEXING_LOW",
    ))
    .await
    .unwrap();
    let adapter = &config.proxies["mieru-loopback"];
    let target = Metadata {
        dst_ip: Some(tcp.ip()),
        dst_port: tcp.port(),
        ..Metadata::default()
    };
    let before_reset = tcp_underlays();
    let mut old = adapter.dial_tcp(&target).await.unwrap();
    adapter.reset_sessions();
    assert!(
        matches!(
            timeout(Duration::from_secs(2), old.read(&mut [0; 16])).await,
            Ok(Ok(0) | Err(_))
        ),
        "reset must retire the old live session"
    );

    let mut fresh = adapter.dial_tcp(&target).await.unwrap();
    fresh.write_all(b"new session").await.unwrap();
    let mut sample = [0; 11];
    timeout(DEADLINE, fresh.read_exact(&mut sample))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&sample, b"new session");
    assert_eq!(
        tcp_underlays() - before_reset,
        2,
        "reset opens a fresh carrier"
    );
}
