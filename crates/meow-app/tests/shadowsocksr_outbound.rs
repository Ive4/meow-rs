#![cfg(feature = "ssr")]

#[path = "support/outbound_loopback.rs"]
mod loopback;

use loopback::{
    echo_origins, socks_request, spawn, spawn_command, tcp_port, tcp_roundtrip, udp_port,
    udp_roundtrip, DEADLINE,
};
use serde_json::json;
use std::path::Path;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::time::timeout;

const PASSWORD: &str = "ssr-loopback-fixture";
const FIXTURE_REVISION: &str = "fd723a92c488d202b407323f0512987346944136";

#[derive(Clone, Copy, Debug)]
struct Method {
    cipher: &'static str,
    protocol: &'static str,
    obfs: &'static str,
}

const METHODS: [Method; 11] = [
    Method {
        cipher: "aes-256-cfb",
        protocol: "origin",
        obfs: "plain",
    },
    Method {
        cipher: "aes-128-ctr",
        protocol: "auth_sha1_v4",
        obfs: "http_post",
    },
    Method {
        cipher: "aes-128-cfb",
        protocol: "auth_aes128_md5",
        obfs: "http_simple",
    },
    Method {
        cipher: "aes-256-cfb",
        protocol: "auth_aes128_sha1",
        obfs: "plain",
    },
    Method {
        cipher: "none",
        protocol: "auth_chain_a",
        obfs: "random_head",
    },
    Method {
        cipher: "none",
        protocol: "auth_chain_b",
        obfs: "tls1.2_ticket_auth",
    },
    Method {
        cipher: "aes-128-cfb",
        protocol: "auth_aes128_sha1",
        obfs: "tls1.2_ticket_fastauth",
    },
    Method {
        cipher: "aes-192-ctr",
        protocol: "origin",
        obfs: "plain",
    },
    Method {
        cipher: "aes-256-ctr",
        protocol: "origin",
        obfs: "plain",
    },
    Method {
        cipher: "aes-192-cfb",
        protocol: "origin",
        obfs: "plain",
    },
    Method {
        cipher: "rc4-md5",
        protocol: "origin",
        obfs: "plain",
    },
];

fn outbound(port: u16, mixed: u16, method: Method, password: &str, udp: bool) -> String {
    let Method {
        cipher,
        protocol,
        obfs,
    } = method;
    let parameters = if protocol == "auth_aes128_md5" {
        "    protocol-param: '1001:loopback-user'\n    obfs-param: 'fixture.invalid#X-Loopback: meow'\n"
    } else {
        ""
    };
    format!(
        "strict: true
mode: rule
log-level: warning
allow-lan: false
mixed-port: {mixed}
proxies:
  - name: ssr-loopback
    type: ssr
    server: 127.0.0.1
    port: {port}
    password: '{password}'
    cipher: {cipher}
    protocol: {protocol}
    obfs: {obfs}
    udp: {udp}
{parameters}rules: ['MATCH,ssr-loopback']
"
    )
}

#[tokio::test]
async fn ssr_loads_selected_protocols_and_obfuscators() {
    for method in METHODS {
        for udp in [true, false] {
            let config = meow_config::load_config_from_str(&outbound(1, 0, method, PASSWORD, udp))
                .await
                .unwrap_or_else(|error| panic!("{method:?}: {error:#}"));
            let adapter = &config.proxies["ssr-loopback"];
            assert_eq!(adapter.adapter_type().to_string(), "ShadowsocksR");
            assert_eq!(adapter.support_udp(), udp);
        }
    }
}

#[tokio::test]
async fn ssr_rejects_missing_fields_and_invalid_combinations() {
    let yaml = outbound(1, 0, METHODS[2], PASSWORD, true);
    for (replace, with, reason) in [
        (
            "password: 'ssr-loopback-fixture'",
            "password: ''",
            "password",
        ),
        (
            "cipher: aes-128-cfb",
            "cipher: aes-128-gcm",
            "stream cipher",
        ),
        ("protocol: auth_aes128_md5", "protocol: unknown", "protocol"),
        ("obfs: http_simple", "obfs: unknown", "obfs"),
        (
            "protocol-param: '1001:loopback-user'",
            "protocol-param: 'wrong:loopback-user'",
            "protocol-param",
        ),
        ("port: 1", "port: 0", "port"),
        ("udp: true", "udp: pending", "udp"),
    ] {
        let result = meow_config::load_config_from_str(&yaml.replace(replace, with)).await;
        let Err(error) = result else {
            panic!("SSR accepted invalid {reason}")
        };
        let message = format!("{error:#}");
        assert!(
            message.contains(reason),
            "expected {reason:?}, got {message:?}"
        );
        assert!(!message.contains(PASSWORD));
        assert!(!message.contains("loopback-user"));
    }
}

async fn start_reference(peer: &Path, home: &Path, port: u16, method: Method) -> Child {
    let mut options = json!({
        "server": "127.0.0.1",
        "server_port": port,
        "password": PASSWORD,
        "method": method.cipher,
        "protocol": method.protocol,
        "obfs": method.obfs,
        "out_bind": "127.0.0.1",
        "dns_ipv6": false,
        "forbidden_ip": "",
    });
    if method.protocol == "auth_aes128_md5" {
        options["protocol_param"] = json!("64#1001:loopback-user");
        options["obfs_param"] = json!("fixture.invalid");
    }
    let path = home.join("ssr.json");
    std::fs::write(&path, options.to_string()).unwrap();
    let python = std::env::var_os("MEOW_TEST_SSR_PYTHON").unwrap_or_else(|| "python3".into());
    let mut command = Command::new(python);
    command
        .arg("-B")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/ssr_peer.py"));
    command.arg(peer).arg(path).current_dir(home);
    spawn_command(command, home, port).await
}

#[tokio::test]
#[ignore = "requires pinned ShadowsocksR sources and OpenSSL named by MEOW_TEST_SSR_REPO and MEOW_TEST_SSR_OPENSSL"]
async fn ssr_forwards_tcp_and_udp_to_the_reference_server() {
    let peer = std::env::var_os("MEOW_TEST_SSR_REPO").expect("MEOW_TEST_SSR_REPO");
    let peer = Path::new(&peer).canonicalize().unwrap();
    let revision = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&peer)
        .output()
        .await
        .unwrap();
    assert!(revision.status.success());
    assert_eq!(
        String::from_utf8_lossy(&revision.stdout).trim(),
        FIXTURE_REVISION
    );
    let status = Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=no"])
        .current_dir(&peer)
        .output()
        .await
        .unwrap();
    assert!(status.status.success() && status.stdout.is_empty());
    let (tcp, udp, accepted, datagrams) = echo_origins().await;
    let binary = Path::new(env!("CARGO_BIN_EXE_meow"));
    for method in METHODS {
        let (port, mixed) = (udp_port(), tcp_port());
        let peer_home = tempfile::tempdir().unwrap();
        let _server = start_reference(&peer, peer_home.path(), port, method).await;
        let home = tempfile::tempdir().unwrap();
        let mut yaml = outbound(port, mixed, method, PASSWORD, true);
        let _front = if method.obfs == "tls1.2_ticket_auth" {
            let front_port = tcp_port();
            let front_yaml = format!("mixed-port: {front_port}\nallow-lan: false\nmode: direct\n");
            let front_home = tempfile::tempdir().unwrap();
            let front = spawn(binary, front_home.path(), &front_yaml, front_port).await;
            yaml = yaml.replace(
                "rules:",
                &format!(
                    "    dialer-proxy: front\n  - {{name: front, type: socks5, server: 127.0.0.1, port: {front_port}, udp: true}}\nrules:"
                ),
            );
            Some((front, front_home))
        } else {
            None
        };
        let _client = spawn(binary, home.path(), &yaml, mixed).await;
        // The reference server closes both sockets on receipt of a TCP FIN.
        let tcp_result = timeout(DEADLINE, tcp_roundtrip(mixed, tcp, false))
            .await
            .map_err(std::io::Error::other)
            .and_then(|result| result);
        if let Err(error) = tcp_result {
            panic!(
                "TCP echo failed for {method:?}: {error}\nPeer log:\n{}\nClient log:\n{}",
                std::fs::read_to_string(peer_home.path().join("process.log")).unwrap_or_default(),
                std::fs::read_to_string(home.path().join("process.log")).unwrap_or_default()
            );
        }
        timeout(DEADLINE, udp_roundtrip(mixed, udp, 310))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "UDP echo timed out for {method:?}. Echo received {} datagrams.\n{}",
                    datagrams.load(Ordering::Relaxed),
                    std::fs::read_to_string(peer_home.path().join("process.log"))
                        .unwrap_or_default()
                );
            });
    }
    assert_eq!(accepted.load(Ordering::Relaxed), METHODS.len());

    let method = METHODS[2];
    let (port, mixed) = (udp_port(), tcp_port());
    let peer_home = tempfile::tempdir().unwrap();
    let _server = start_reference(&peer, peer_home.path(), port, method).await;
    let home = tempfile::tempdir().unwrap();
    let _client = spawn(
        binary,
        home.path(),
        &outbound(port, mixed, method, "wrong-password", true),
        mixed,
    )
    .await;
    timeout(DEADLINE, async {
        let (mut stream, reply) = socks_request(mixed, 1, tcp).await;
        if reply[1] == 0 {
            let _ = stream.write_all(b"wrong credentials").await;
            assert!(matches!(stream.read(&mut [0; 64]).await, Ok(0) | Err(_)));
        }
    })
    .await
    .expect("wrong password should terminate the authenticated stream");
    assert_eq!(accepted.load(Ordering::Relaxed), METHODS.len());
}
