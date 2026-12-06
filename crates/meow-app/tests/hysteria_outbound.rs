#![cfg(feature = "hysteria")]

#[path = "support/outbound_loopback.rs"]
mod loopback;

use base64::prelude::*;
use loopback::{
    echo_origins, socks_request, spawn, spawn_command, tcp_port, tcp_roundtrip, udp_port,
    udp_roundtrip, DEADLINE,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::time::timeout;

const PASSWORD: &str = "hysteria-v1-loopback";
const XPLUS: &str = "hysteria-v1-xplus-fixture";
const FIXTURE_SHA256: &str = "1001bd4a83f6addac166bfdfc3e777f3b751bb397e11b5d8f1d6ec1c2dd44023";
const FIXTURE_COMMIT: &str = "57c5164854d6cfe00bead730cce731da2babe406";

fn outbound(port: u16, mixed: u16, options: &str) -> String {
    format!(
        "strict: true
allow-lan: false
mode: rule
log-level: debug
mixed-port: {mixed}
proxies:
  - name: hy1-loopback
    type: hysteria
    server: 127.0.0.1
    port: {port}
    up: '8 Mbps'
    down: 16
{options}
rules: ['MATCH,hy1-loopback']
"
    )
}

fn auth_bytes() -> String {
    format!("    auth: '{}'", BASE64_STANDARD.encode(PASSWORD))
}

#[tokio::test]
async fn hysteria_v1_loads_both_auth_forms_and_udp_transports() {
    for options in [
        format!("    auth-str: '{PASSWORD}'\n    protocol: udp"),
        format!("{}\n    protocol: wechat-video\n    obfs: '{XPLUS}'\n    fast-open: true", auth_bytes()),
        "    up-speed: 8\n    down-speed: 16\n    obfs-protocol: udp\n    recv-window-conn: 1048576\n    recv-window: 4194304\n    ech-opts: {enable: false}".into(),
    ] {
        let config = meow_config::load_config_from_str(&outbound(1, 0, &options))
            .await
            .unwrap_or_else(|error| panic!("hysteria v1 configuration: {error:#}"));
        let proxy = &config.proxies["hy1-loopback"];
        assert_eq!(proxy.adapter_type().to_string(), "Hysteria");
        assert!(proxy.support_udp());
    }
}

#[tokio::test]
async fn hysteria_v1_rejects_invalid_configurations() {
    let valid = outbound(1, 0, &format!("    auth-str: '{PASSWORD}'"));
    let cases = [
        (valid.replace("down: 16", "down: 0"), "down"),
        (valid.replace("up: '8 Mbps'", "up: malformed"), "up"),
        (
            outbound(
                1,
                0,
                &format!("    auth: '@bad'\n    auth-str: '{PASSWORD}'"),
            ),
            "auth",
        ),
        (outbound(1, 0, "    protocol: invalid"), "protocol"),
        (outbound(1, 0, "    alpn: []"), "alpn"),
        (outbound(1, 0, "    ech-opts: {enable: true}"), "ech-opts"),
        (outbound(1, 0, "    fingerprint: 'abc'"), "fingerprint"),
        (outbound(1, 0, "    recv-window: -1"), "recv-window"),
    ];
    for (yaml, field) in cases {
        let Err(error) = meow_config::load_config_from_str(&yaml).await else {
            panic!("hysteria v1 accepted invalid {field}");
        };
        let message = format!("{error:#}");
        assert!(message.contains(field), "expected {field}: {message}");
        assert!(!message.contains(PASSWORD));
    }
}

async fn reference_server(
    peer: &Path,
    home: &Path,
    port: u16,
    protocol: &str,
    obfs: &str,
) -> (Child, String) {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let fingerprint = Sha256::digest(certificate.cert.der().as_ref());
    let cert = home.join("cert.pem");
    let key = home.join("key.pem");
    std::fs::write(&cert, certificate.cert.pem()).unwrap();
    std::fs::write(&key, certificate.key_pair.serialize_pem()).unwrap();
    let metrics = tcp_port();
    let config = json!({
        "listen": format!("127.0.0.1:{port}"),
        "prometheus_listen": format!("127.0.0.1:{metrics}"),
        "auth": {"mode": "passwords", "config": [PASSWORD]},
        "up": "4 Mbps",
        "down": "8 Mbps",
        "cert": cert,
        "key": key,
        "protocol": protocol,
        "obfs": obfs,
        "disable_mtu_discovery": true,
        "bind_outbound": {"address": "127.0.0.1"},
    });
    let path = home.join("server.json");
    std::fs::write(&path, config.to_string()).unwrap();
    let mut command = Command::new(peer);
    command
        .args(["server", "--no-check", "--config"])
        .arg(path)
        .current_dir(home);
    (
        spawn_command(command, home, metrics).await,
        format!("{fingerprint:x}"),
    )
}

#[tokio::test]
#[ignore = "requires the official and UDP-budget Hysteria v1.3.5 fixtures"]
async fn hysteria_v1_forwards_tcp_and_udp_to_the_reference_server() {
    let peer = std::env::var_os("MEOW_TEST_HYSTERIA_V1_EXE").expect("MEOW_TEST_HYSTERIA_V1_EXE");
    let peer = Path::new(&peer).canonicalize().unwrap();
    let digest = Sha256::digest(std::fs::read(&peer).unwrap());
    assert_eq!(format!("{digest:x}"), FIXTURE_SHA256);
    let version = Command::new(&peer).arg("--version").output().await.unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains("v1.3.5"));
    let fragment_peer = std::env::var_os("MEOW_TEST_HYSTERIA_V1_FRAGMENT_EXE")
        .expect("MEOW_TEST_HYSTERIA_V1_FRAGMENT_EXE");
    let fragment_peer = Path::new(&fragment_peer).canonicalize().unwrap();
    let version = Command::new(&fragment_peer)
        .arg("--version")
        .output()
        .await
        .unwrap();
    assert!(version.status.success());
    let version = String::from_utf8_lossy(&version.stdout);
    assert!(version.contains("v1.3.5-udp-test") && version.contains(FIXTURE_COMMIT));

    let (tcp, udp, accepted, datagrams) = echo_origins().await;
    let binary = Path::new(env!("CARGO_BIN_EXE_meow"));
    let mut transferred = 0;
    for (executable, protocol, obfs, auth, fast_open, size) in [
        (
            &peer,
            "udp",
            "",
            format!("    auth-str: '{PASSWORD}'"),
            false,
            310,
        ),
        (
            &peer,
            "udp",
            XPLUS,
            format!("{}\n    auth-str: 'unused-fallback'", auth_bytes()),
            false,
            310,
        ),
        (&peer, "wechat-video", XPLUS, auth_bytes(), true, 310),
        (&fragment_peer, "udp", "", auth_bytes(), false, 3600),
    ] {
        let (port, mixed) = (udp_port(), tcp_port());
        let remote = tempfile::tempdir().unwrap();
        let (_server, fingerprint) =
            reference_server(executable, remote.path(), port, protocol, obfs).await;
        let home = tempfile::tempdir().unwrap();
        let options = format!(
            "{auth}\n    protocol: {protocol}\n    obfs: '{obfs}'\n    fast-open: {fast_open}\n    sni: localhost\n    fingerprint: {fingerprint}"
        );
        let _client = spawn(binary, home.path(), &outbound(port, mixed, &options), mixed).await;
        // The v1 reference ends both directions when either copy reaches EOF.
        timeout(DEADLINE, tcp_roundtrip(mixed, tcp, false))
            .await
            .unwrap_or_else(|_| panic!("TCP echo timed out for Hysteria v1 {protocol}"))
            .unwrap_or_else(|error| {
                panic!(
                    "TCP echo failed for Hysteria v1 {protocol}: {error}\nPeer:\n{}\nmeow:\n{}",
                    std::fs::read_to_string(remote.path().join("process.log")).unwrap_or_default(),
                    std::fs::read_to_string(home.path().join("process.log")).unwrap_or_default(),
                )
            });
        timeout(DEADLINE, udp_roundtrip(mixed, udp, size))
            .await
            .unwrap_or_else(|_| panic!(
                "Hysteria v1 {protocol} UDP echo timed out ({size} bytes, {} datagrams received at origin)\nPeer:\n{}\nmeow:\n{}",
                datagrams.load(Ordering::Relaxed),
                std::fs::read_to_string(remote.path().join("process.log")).unwrap_or_default(),
                std::fs::read_to_string(home.path().join("process.log")).unwrap_or_default(),
            ));
        transferred += 1;
    }
    assert_eq!(accepted.load(Ordering::Relaxed), transferred);

    let port = udp_port();
    let remote = tempfile::tempdir().unwrap();
    let (_server, fingerprint) = reference_server(&peer, remote.path(), port, "udp", "").await;
    for (options, reason) in [
        (
            format!("    auth-str: 'wrong-password'\n    fingerprint: {fingerprint}"),
            "wrong authentication",
        ),
        (
            format!("    auth-str: '{PASSWORD}'\n    sni: localhost"),
            "untrusted certificate",
        ),
        (
            format!(
                "    auth-str: '{PASSWORD}'\n    skip-cert-verify: true\n    fingerprint: '{}'",
                "00".repeat(32)
            ),
            "wrong certificate pin",
        ),
    ] {
        let mixed = tcp_port();
        let home = tempfile::tempdir().unwrap();
        let _client = spawn(binary, home.path(), &outbound(port, mixed, &options), mixed).await;
        timeout(DEADLINE, async {
            let (mut stream, reply) = socks_request(mixed, 1, tcp).await;
            if reply[1] == 0 {
                let _ = stream.write_all(b"unauthorized").await;
                assert!(
                    matches!(stream.read(&mut [0; 64]).await, Ok(0) | Err(_)),
                    "{reason} allowed TCP data"
                );
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{reason} kept the connection open"));
        assert_eq!(
            accepted.load(Ordering::Relaxed),
            transferred,
            "{reason} reached the echo origin"
        );
    }
}
