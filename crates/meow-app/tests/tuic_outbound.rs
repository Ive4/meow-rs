#![cfg(feature = "tuic")]

#[path = "support/outbound_loopback.rs"]
mod loopback;

use loopback::{
    echo_origins, socks_request, spawn, tcp_port, tcp_roundtrip, udp_port, udp_roundtrip, DEADLINE,
};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::timeout;

const TOKEN: &str = "tuic-v4-loopback-fixture";
const UUID: &str = "9faaf480-e791-4212-bf95-d82423519aa1";
const PASSWORD: &str = "tuic-v5-loopback-fixture";

fn outbound_yaml(port: u16, mixed: u16, credentials: &str, relay_mode: &str) -> String {
    format!(
        "strict: true
mode: rule
log-level: warning
allow-lan: false
mixed-port: {mixed}
proxies:
  - name: tuic-loopback
    type: tuic
    server: localhost
    ip: 127.0.0.1
    port: {port}
    skip-cert-verify: true
    request-timeout: 3000
    udp-relay-mode: {relay_mode}
{credentials}
rules: ['MATCH,tuic-loopback']
"
    )
}

fn v4(token: &str) -> String {
    format!("    token: '{token}'")
}

fn v5(password: &str) -> String {
    format!("    uuid: '{UUID}'\n    password: '{password}'")
}

#[tokio::test]
async fn tuic_configuration_accepts_both_versions_and_relay_modes() {
    for credentials in [v4(TOKEN), v5(PASSWORD)] {
        for relay in ["native", "quic"] {
            let yaml = outbound_yaml(1, 0, &credentials, relay);
            let config = meow_config::load_config_from_str(&yaml)
                .await
                .unwrap_or_else(|err| panic!("valid TUIC configuration for {relay}: {err:#}"));
            let adapter = &config.proxies["tuic-loopback"];
            assert_eq!(adapter.adapter_type().to_string(), "Tuic");
            assert!(adapter.support_udp());
        }
    }
}

#[tokio::test]
async fn tuic_configuration_rejects_invalid_credentials_or_relay() {
    let conflicting = format!("{}\n{}", v4(TOKEN), v5(PASSWORD));
    for (credentials, relay, hint) in [
        (conflicting, "native", "mutually exclusive"),
        (
            format!("    uuid: 'not-a-uuid'\n    password: '{PASSWORD}'"),
            "native",
            "uuid",
        ),
        (format!("    uuid: '{UUID}'"), "native", "password"),
        (v4(TOKEN), "bad-mode", "udp-relay-mode"),
    ] {
        let yaml = outbound_yaml(1, 0, &credentials, relay);
        let result = meow_config::load_config_from_str(&yaml).await;
        let Err(error) = result else {
            panic!("invalid TUIC configuration accepted: {hint}")
        };
        let message = format!("{error:#}");
        assert!(
            message.contains(hint),
            "wanted {hint:?}, received {message:?}"
        );
        assert!(!message.contains(PASSWORD) && !message.contains(TOKEN));
    }
}

#[tokio::test]
#[ignore = "requires the local Mihomo v1.19.34 executable named by MEOW_TEST_MIHOMO_EXE"]
async fn tuic_forwards_tcp_and_udp_to_mihomo() {
    let peer = std::env::var_os("MEOW_TEST_MIHOMO_EXE").expect("MEOW_TEST_MIHOMO_EXE");
    let peer = Path::new(&peer).canonicalize().unwrap();
    let version = Command::new(&peer).arg("-v").output().await.unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains("v1.19.34"));
    let reference = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let fingerprint = format!("{:x}", Sha256::digest(cert.cert.der().as_ref()));
    let certificate = reference.path().join("cert.pem");
    let private_key = reference.path().join("key.pem");
    std::fs::write(&certificate, cert.cert.pem()).unwrap();
    std::fs::write(&private_key, cert.key_pair.serialize_pem()).unwrap();
    let certificate = serde_json::to_string(certificate.to_str().unwrap()).unwrap();
    let private_key = serde_json::to_string(private_key.to_str().unwrap()).unwrap();
    let (port, api) = (udp_port(), tcp_port());
    let peer_yaml = format!(
        "mode: rule
log-level: debug
allow-lan: false
external-controller: 127.0.0.1:{api}
rules: ['MATCH,DIRECT']
listeners:
  - name: tuic-reference
    type: tuic
    listen: 127.0.0.1
    port: {port}
    token: ['{TOKEN}']
    users: {{'{UUID}': '{PASSWORD}'}}
    certificate: {certificate}
    private-key: {private_key}
    alpn: [h3]
    authentication-timeout: 1000
"
    );
    let _reference = spawn(&peer, reference.path(), &peer_yaml, api).await;
    let (tcp, udp, accepted, datagrams) = echo_origins().await;
    let meow = Path::new(env!("CARGO_BIN_EXE_meow"));
    // A separate front daemon keeps the outbound QUIC carrier independent
    // of the reference server's loopback detection.
    let front_home = tempfile::tempdir().unwrap();
    let socks_front = tcp_port();
    let front_yaml = format!(
        "mode: rule\nallow-lan: false\nmixed-port: {socks_front}\nrules: ['MATCH,DIRECT']\n"
    );
    let _front = spawn(meow, front_home.path(), &front_yaml, socks_front).await;

    for (version, credentials, payload_len) in [(4, v4(TOKEN), 64), (5, v5(PASSWORD), 3600)] {
        for relay in ["native", "quic"] {
            let mixed = tcp_port();
            let home = tempfile::tempdir().unwrap();
            let yaml = match (version, relay) {
                (4, "quic") => outbound_yaml(
                    port,
                    mixed,
                    &format!("{credentials}\n    fast-open: true"),
                    relay,
                ),
                (5, "native") => outbound_yaml(
                    port,
                    mixed,
                    &format!(
                        "{credentials}\n    fingerprint: '{fingerprint}'\n    disable-sni: true"
                    ),
                    relay,
                )
                .replace("skip-cert-verify: true", "skip-cert-verify: false"),
                (5, "quic") => outbound_yaml(port, mixed, &format!("{credentials}\n    dialer-proxy: socks-front"), relay).replace(
                    "rules:",
                    &format!("  - {{name: socks-front, type: socks5, server: 127.0.0.1, port: {socks_front}, udp: true}}\nrules:"),
                ),
                _ => outbound_yaml(port, mixed, &credentials, relay),
            };
            let yaml = yaml.replace("log-level: warning", "log-level: debug");
            let _daemon = spawn(meow, home.path(), &yaml, mixed).await;
            timeout(DEADLINE, tcp_roundtrip(mixed, tcp, true))
                .await
                .expect("TUIC TCP echo timed out")
                .expect("TUIC TCP echo failed");
            timeout(DEADLINE, udp_roundtrip(mixed, udp, payload_len))
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "TUIC v{version} UDP echo in {relay} mode ({payload_len} bytes). Echo origin received {} datagrams.\nmeow:\n{}\nMihomo:\n{}",
                        datagrams.load(Ordering::Relaxed),
                        std::fs::read_to_string(home.path().join("process.log")).unwrap_or_default(),
                        std::fs::read_to_string(reference.path().join("process.log")).unwrap_or_default()
                    )
                });
        }
    }
    assert_eq!(accepted.load(Ordering::Relaxed), 4);

    for (credentials, trust, reason) in [
        (v4("wrong-token"), true, "v4 rejects a wrong token"),
        (v5("wrong-password"), true, "v5 rejects a wrong password"),
        (
            format!("{}\n    disable-sni: true", v5(PASSWORD)),
            false,
            "v5 rejects an untrusted certificate",
        ),
    ] {
        let mixed = tcp_port();
        let home = tempfile::tempdir().unwrap();
        let yaml = outbound_yaml(port, mixed, &credentials, "native").replace(
            "skip-cert-verify: true",
            &format!("skip-cert-verify: {trust}"),
        );
        let _daemon = spawn(meow, home.path(), &yaml, mixed).await;
        timeout(DEADLINE, async {
            let (mut stream, reply) = socks_request(mixed, 1, tcp).await;
            if reply[1] == 0 {
                let _ = stream.write_all(b"unauthorized").await;
                assert!(matches!(stream.read(&mut [0; 64]).await, Ok(0) | Err(_)));
            }
        })
        .await
        .expect(reason);
        assert_eq!(
            accepted.load(Ordering::Relaxed),
            4,
            "{reason}: unexpected connection to the echo target"
        );
    }
}
