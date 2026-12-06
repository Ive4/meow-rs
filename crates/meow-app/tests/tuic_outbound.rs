#![cfg(feature = "tuic")]

use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};

const DEADLINE: Duration = Duration::from_secs(8);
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

fn tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn udp_port() -> u16 {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn spawn(binary: &Path, home: &Path, yaml: &str, readiness_port: u16) -> Child {
    let config = home.join("config.yaml");
    std::fs::write(&config, yaml).unwrap();
    let log = home.join("process.log");
    let stdout = std::fs::File::create(&log).unwrap();
    let stderr = stdout.try_clone().unwrap();
    let mut child = Command::new(binary)
        .args(["-d"])
        .arg(home)
        .arg("-f")
        .arg(&config)
        .kill_on_drop(true)
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .unwrap();
    let ready = timeout(DEADLINE, async {
        while child.try_wait().unwrap().is_none() {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, readiness_port))
                .await
                .is_ok()
            {
                return true;
            }
            sleep(Duration::from_millis(25)).await;
        }
        false
    })
    .await;
    assert!(
        matches!(ready, Ok(true)),
        "{} failed to start: {}",
        binary.display(),
        std::fs::read_to_string(log).unwrap_or_default()
    );
    child
}

async fn echo_origins() -> (SocketAddr, SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (tcp_addr, udp_addr) = (tcp.local_addr().unwrap(), udp.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let counts = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((conn, _)) = tcp.accept().await {
            counts.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let (mut reader, mut writer) = conn.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    let datagrams = Arc::new(AtomicUsize::new(0));
    let udp_counts = Arc::clone(&datagrams);
    tokio::spawn(async move {
        let mut buf = vec![0; 8192];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            udp_counts.fetch_add(1, Ordering::Relaxed);
            udp.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    (tcp_addr, udp_addr, accepted, datagrams)
}

fn udp_header(addr: SocketAddr) -> [u8; 10] {
    let SocketAddr::V4(addr) = addr else {
        panic!("IPv4 loopback expected")
    };
    let [a, b, c, d] = addr.ip().octets();
    let [hi, lo] = addr.port().to_be_bytes();
    [0, 0, 0, 1, a, b, c, d, hi, lo]
}

async fn socks_request(port: u16, command: u8, dst: SocketAddr) -> (TcpStream, [u8; 10]) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut auth = [0; 2];
    stream.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [5, 0]);
    let mut request = udp_header(dst);
    request[0] = 5;
    request[1] = command;
    stream.write_all(&request).await.unwrap();
    let mut response = [0; 10];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response[0], 5);
    (stream, response)
}

async fn tcp_roundtrip(mixed: u16, dst: SocketAddr) {
    let (stream, reply) = socks_request(mixed, 1, dst).await;
    assert_eq!(reply[1], 0, "SOCKS CONNECT failed: {reply:?}");
    let payload: Vec<_> = (0..160_000).map(|index| (index % 251) as u8).collect();
    let (mut reader, mut writer) = stream.into_split();
    let upload = async {
        writer.write_all(&payload).await.unwrap();
        writer.shutdown().await.unwrap();
    };
    let download = async {
        let mut echoed = Vec::new();
        reader.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
    };
    tokio::join!(upload, download);
}

async fn udp_roundtrip(mixed: u16, dst: SocketAddr, payload_len: usize) {
    let association = "0.0.0.0:0".parse().unwrap();
    let (_control, reply) = socks_request(mixed, 3, association).await;
    assert_eq!(reply[..4], [5, 0, 0, 1]);
    let relay = SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut frame = udp_header(dst).to_vec();
    frame.extend((0..payload_len).map(|i| (i % 251) as u8));
    let mut echoed = vec![0; frame.len() + 1];
    for sequence in [0, 1, 2] {
        frame[10] = sequence;
        socket.send_to(&frame, relay).await.unwrap();
        let (size, source) = socket.recv_from(&mut echoed).await.unwrap();
        assert_eq!(source, relay);
        assert_eq!(&echoed[..size], frame);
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
            timeout(DEADLINE, tcp_roundtrip(mixed, tcp))
                .await
                .expect("TUIC TCP echo");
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
