#![cfg(feature = "ssh")]

#[allow(dead_code)]
#[path = "support/outbound_loopback.rs"]
mod loopback;

use loopback::{
    echo_origins, socks_request, spawn, spawn_command, tcp_port, tcp_roundtrip, DEADLINE,
};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::process::Command;
use tokio::time::{sleep, timeout};

const PASSWORD: &str = "ssh-loopback-password";
const PASSPHRASE: &str = "ssh-loopback-key-passphrase";

fn outbound(port: u16, mixed: u16, options: &str) -> String {
    format!(
        "strict: true
allow-lan: false
mode: rule
log-level: debug
mixed-port: {mixed}
proxies:
  - name: ssh-loopback
    type: ssh
    server: 127.0.0.1
    port: {port}
    username: loopback
{options}
rules: ['MATCH,ssh-loopback']
"
    )
}

fn password() -> String {
    format!("    password: '{PASSWORD}'")
}

fn inline_key(pem: &str, passphrase: &str) -> String {
    let mut options = format!("    private-key-passphrase: '{passphrase}'\n    private-key: |\n");
    for line in pem.lines() {
        options.push_str("      ");
        options.push_str(line);
        options.push('\n');
    }
    options
}

#[tokio::test]
async fn ssh_is_a_tcp_outbound() {
    let yaml = outbound(1, 0, &password());
    let config = meow_config::load_config_from_str(&yaml)
        .await
        .unwrap_or_else(|error| panic!("SSH configuration: {error:#}"));
    let adapter = &config.proxies["ssh-loopback"];
    assert_eq!(adapter.adapter_type().to_string(), "Ssh");
    assert!(!adapter.support_udp());
}

#[tokio::test]
async fn ssh_rejects_malformed_options() {
    for (yaml, field) in [
        (
            outbound(1, 0, &password()).replace("username: loopback", "username: ''"),
            "username",
        ),
        (
            outbound(1, 0, "    host-key: ['invalid-public-key']"),
            "host-key",
        ),
        (
            outbound(1, 0, "    host-key-algorithms: ['invalid-algorithm']"),
            "host-key-algorithms",
        ),
        (
            outbound(
                1,
                0,
                "    private-key-passphrase: 'unused-fixture-passphrase'",
            ),
            "private-key",
        ),
    ] {
        let Err(error) = meow_config::load_config_from_str(&yaml).await else {
            panic!("SSH accepted malformed {field}");
        };
        let message = format!("{error:#}");
        assert!(message.contains(field), "{message}");
        assert!(!message.contains(PASSWORD));
    }
}

async fn cli_test(binary: &Path, home: &Path, yaml: &str) -> (bool, String) {
    let file = home.join("check.yaml");
    std::fs::write(&file, yaml).unwrap();
    let output = Command::new(binary)
        .arg("-d")
        .arg(home)
        .arg("-f")
        .arg(file)
        .arg("-t")
        .output()
        .await
        .unwrap();
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), log)
}

#[tokio::test]
#[ignore = "requires the local Go SSH fixture named by MEOW_TEST_SSH_PEER_EXE"]
async fn ssh_forwards_only_through_authenticated_ssh_channels() {
    let peer = std::env::var_os("MEOW_TEST_SSH_PEER_EXE").expect("MEOW_TEST_SSH_PEER_EXE");
    let remote = tempfile::tempdir().unwrap();
    let port = tcp_port();
    let mut command = Command::new(peer);
    command
        .arg("-port")
        .arg(port.to_string())
        .arg("-dir")
        .arg(remote.path());
    let _peer = spawn_command(command, remote.path(), port).await;
    let pin = std::fs::read_to_string(remote.path().join("host.pub")).unwrap();
    let wrong_pin = std::fs::read_to_string(remote.path().join("client.pub")).unwrap();
    let private_key = std::fs::read_to_string(remote.path().join("client.key")).unwrap();
    let rsa_pin = std::fs::read_to_string(remote.path().join("rsa-host.pub")).unwrap();
    let rsa_key = std::fs::read_to_string(remote.path().join("rsa-client.key")).unwrap();
    let pinned = format!(
        "    host-key: ['{}', '{}']\n    host-key-algorithms: [ssh-ed25519]",
        wrong_pin.trim(),
        pin.trim()
    );
    let pinned_rsa = format!(
        "    host-key: ['{}']\n    host-key-algorithms: [rsa-sha2-512]",
        rsa_pin.trim()
    );
    let binary = Path::new(env!("CARGO_BIN_EXE_meow"));
    let (tcp, udp, accepted, datagrams) = echo_origins().await;
    let sessions = || {
        std::fs::read_to_string(remote.path().join("sessions.log"))
            .unwrap()
            .lines()
            .count()
    };

    let mut forwarded = 0;
    for (auth, trust, file_key) in [
        (password(), pinned.as_str(), false),
        (inline_key(&private_key, PASSPHRASE), pinned.as_str(), false),
        (inline_key(&rsa_key, ""), pinned_rsa.as_str(), false),
        (
            format!("    private-key: client.key\n    private-key-passphrase: '{PASSPHRASE}'"),
            pinned.as_str(),
            true,
        ),
        (password(), "", false),
    ] {
        let home = tempfile::tempdir().unwrap();
        if file_key {
            std::fs::write(home.path().join("client.key"), &private_key).unwrap();
        }
        let mixed = tcp_port();
        let yaml = outbound(port, mixed, &format!("{auth}\n{trust}"));
        if trust.is_empty() {
            let (valid, log) = cli_test(binary, home.path(), &yaml).await;
            assert!(valid, "{log}");
            assert!(log.contains("host key is not pinned"), "{log}");
        }
        let before = sessions();
        let _meow = spawn(binary, home.path(), &yaml, mixed).await;
        let result = timeout(DEADLINE, async {
            tokio::try_join!(
                tcp_roundtrip(mixed, tcp, true),
                tcp_roundtrip(mixed, tcp, true)
            )
        })
        .await;
        assert!(
            matches!(result, Ok(Ok(_))),
            "SSH forwards both streams: {result:?}\nmeow:\n{}\npeer:\n{}",
            std::fs::read_to_string(home.path().join("process.log")).unwrap_or_default(),
            std::fs::read_to_string(remote.path().join("process.log")).unwrap_or_default()
        );
        assert_eq!(sessions(), before + 1, "the channels share one SSH session");
        forwarded += 2;
    }
    assert_eq!(accepted.load(Ordering::Relaxed), forwarded);

    for (auth, trust, reason) in [
        (
            "    password: 'wrong-fixture-password'".to_string(),
            pinned.clone(),
            "incorrect password",
        ),
        (
            password(),
            format!("    host-key: ['{}']", wrong_pin.trim()),
            "mismatched host key",
        ),
        (
            password(),
            pinned.replace("ssh-ed25519]", "ecdsa-sha2-nistp256]"),
            "nonnegotiable host-key algorithm",
        ),
    ] {
        let home = tempfile::tempdir().unwrap();
        let mixed = tcp_port();
        let yaml = outbound(port, mixed, &format!("{auth}\n{trust}"));
        let before = sessions();
        let _meow = spawn(binary, home.path(), &yaml, mixed).await;
        timeout(DEADLINE, async {
            let (mut stream, reply) = socks_request(mixed, 1, tcp).await;
            if reply[1] == 0 {
                let _ = stream.write_all(b"must not be relayed").await;
                assert!(
                    matches!(stream.read(&mut [0; 64]).await, Ok(0) | Err(_)),
                    "{reason} allowed TCP data"
                );
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{reason} kept the stream open"));
        assert_eq!(sessions(), before, "{reason} authenticated a session");
        assert_eq!(accepted.load(Ordering::Relaxed), forwarded, "{reason}");
    }

    let home = tempfile::tempdir().unwrap();
    let invalid = outbound(port, 0, &inline_key(&private_key, "wrong-passphrase"));
    let (valid, log) = cli_test(binary, home.path(), &invalid).await;
    assert!(!valid && log.contains("private-key"), "{log}");
    assert!(!log.contains("wrong-passphrase") && !log.contains(PASSPHRASE));

    let mixed = tcp_port();
    let yaml = outbound(port, mixed, &format!("{}\n{pinned}", password())).replace(
        &format!("mixed-port: {mixed}"),
        &format!(
            "listeners:\n  - name: ssh-only\n    type: mixed\n    listen: 127.0.0.1\n    port: {mixed}\n    proxy: ssh-loopback"
        ),
    );
    let _meow = spawn(binary, home.path(), &yaml, mixed).await;
    let (_control, reply) = socks_request(mixed, 3, "0.0.0.0:0".parse().unwrap()).await;
    assert_eq!(reply[..4], [5, 0, 0, 1]);
    let relay = SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut frame = vec![0, 0, 0, 1, 127, 0, 0, 1];
    frame.extend_from_slice(&udp.port().to_be_bytes());
    frame.extend_from_slice(b"ssh UDP must stay blocked");
    socket.send_to(&frame, relay).await.unwrap();
    timeout(DEADLINE, async {
        let log_path = home.path().join("process.log");
        loop {
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            if log.contains("forced proxy does not support UDP") {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the forced SSH proxy must reject UDP");
    assert_eq!(datagrams.load(Ordering::Relaxed), 0);
}
