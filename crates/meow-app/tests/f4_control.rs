#![cfg(feature = "listener-mixed")]

#[allow(dead_code)]
#[path = "support/outbound_loopback.rs"]
mod loopback;

use std::fmt::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::time::timeout;

async fn spawn_meow(home: &Path, yaml: &str, controller: u16) -> Child {
    let config = home.join("config.yaml");
    std::fs::write(&config, yaml).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
    command
        .arg("-d")
        .arg(home)
        .arg("-f")
        .arg(config)
        .env("MEOW_RUNTIME_DIR", home.join("runtime"));
    loopback::spawn_command(command, home, controller).await
}

async fn api(port: u16, method: &str, path: &str, body: &str) -> (u16, Value) {
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).await.unwrap();
    let (head, payload) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let data = if payload.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(payload).unwrap()
    };
    (status, data)
}

async fn group_members(controller: u16, group: &str) -> Vec<String> {
    let (status, group) = api(controller, "GET", &format!("/proxies/{group}"), "").await;
    assert_eq!(status, 200, "{group}");
    serde_json::from_value(group["all"].clone()).unwrap()
}

fn write_provider(home: &Path, file: &str, nodes: &[(&str, u16)]) {
    let mut yaml = String::from("proxies:\n");
    for (name, port) in nodes {
        writeln!(
            yaml,
            "  - {{name: {name}, type: http, server: 127.0.0.1, port: {port}}}"
        )
        .unwrap();
    }
    std::fs::write(home.join(file), yaml).unwrap();
}

async fn connect_response(listener: TcpListener, payload: &'static [u8]) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    assert_eq!(line, "CONNECT 127.0.0.1:12345 HTTP/1.1\r\n");
    while line != "\r\n" {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
    }
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .unwrap();
    let mut request = [0; 4];
    stream.read_exact(&mut request).await.unwrap();
    assert_eq!(&request, b"PING");
    stream.write_all(payload).await.unwrap();
}

async fn forwarded_payload(mixed: u16) -> Vec<u8> {
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 12345));
    let (mut conn, reply) = loopback::socks_request(mixed, 1, target).await;
    assert_eq!(reply[1], 0, "SOCKS CONNECT response: {reply:?}");
    conn.write_all(b"PING").await.unwrap();
    let mut response = Vec::new();
    conn.read_to_end(&mut response).await.unwrap();
    response
}

#[tokio::test]
async fn group_include_all_keeps_static_and_dynamic_members() {
    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let mixed = loopback::udp_port();
        let local = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let local_port = local.local_addr().unwrap().port();
        let provider = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let provider_port = provider.local_addr().unwrap().port();
        write_provider(
            home.path(),
            "provider.yaml",
            &[("PROVIDER-HTTP", provider_port)],
        );
        let config = format!(
            "external-controller: 127.0.0.1:{controller}
mixed-port: {mixed}
strict: true
proxies:
  - {{name: LOCAL-HTTP, type: http, server: 127.0.0.1, port: {local_port}}}
proxy-providers:
  feed: {{type: file, path: provider.yaml}}
proxy-groups:
  - {{name: PICK, type: select, include-all: true}}
rules: ['MATCH,PICK']
"
        );
        let mut meow = spawn_meow(home.path(), &config, controller).await;
        let members = group_members(controller, "PICK").await;
        assert_eq!(members, ["LOCAL-HTTP", "PROVIDER-HTTP"]);

        let (status, data) = api(
            controller,
            "PUT",
            "/proxies/PICK",
            r#"{"name":"LOCAL-HTTP"}"#,
        )
        .await;
        assert_eq!(status, 204, "{data}");
        let ((), proxied_response) =
            tokio::join!(connect_response(local, b"LOCAL"), forwarded_payload(mixed));
        assert_eq!(proxied_response, b"LOCAL");

        write_provider(
            home.path(),
            "provider.yaml",
            &[("PROVIDER-NEW", provider_port)],
        );
        let (status, data) = api(controller, "PUT", "/providers/proxies/feed", "").await;
        assert_eq!(status, 204, "{data}");
        let members_after_refresh = group_members(controller, "PICK").await;
        assert_eq!(members_after_refresh, ["LOCAL-HTTP", "PROVIDER-NEW"]);

        let (status, data) = api(
            controller,
            "PUT",
            "/proxies/PICK",
            r#"{"name":"PROVIDER-NEW"}"#,
        )
        .await;
        assert_eq!(status, 204, "{data}");
        let ((), proxied_response) = tokio::join!(
            connect_response(provider, b"PROVIDER"),
            forwarded_payload(mixed)
        );
        assert_eq!(proxied_response, b"PROVIDER");
        meow.kill().await.unwrap();
    })
    .await
    .expect("meow controller and proxy roundtrip timed out");
}

#[tokio::test]
async fn group_include_modes_keep_mihomo_order_and_collision_priority() {
    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let mixed = loopback::udp_port();
        let local = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let local_port = local.local_addr().unwrap().port();
        let remote = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let remote_port = remote.local_addr().unwrap().port();
        write_provider(
            home.path(),
            "alpha.yaml",
            &[("PROVIDER-HTTP", remote_port), ("DUP", remote_port)],
        );
        write_provider(home.path(), "zeta.yaml", &[("Z-HTTP", remote_port)]);
        let config = format!(
            "external-controller: 127.0.0.1:{controller}
mixed-port: {mixed}
strict: true
proxies:
  - {{name: SECOND, type: http, server: 127.0.0.1, port: {local_port}}}
  - {{name: LOCAL-HTTP, type: http, server: 127.0.0.1, port: {local_port}}}
  - {{name: DUP, type: http, server: 127.0.0.1, port: {local_port}}}
proxy-providers:
  zeta: {{type: file, path: zeta.yaml}}
  alpha: {{type: file, path: alpha.yaml}}
proxy-groups:
  - {{name: ALL, type: select, include-all: true}}
  - {{name: STATIC, type: select, include-all-proxies: true}}
  - {{name: DYNAMIC, type: select, include-all-providers: true, use: [zeta]}}
  - {{name: EXPLICIT, type: select, proxies: [SECOND], include-all: true, use: [zeta]}}
  - {{name: MIXED, type: select, proxies: [SECOND], include-all-proxies: true, use: [zeta, alpha]}}
  - {{name: FILTERED, type: select, include-all: true, filter: HTTP, exclude-filter: 'LOCAL|^Z-'}}
  - {{name: EXPANDED, type: select, proxies: [SECOND], include-all-proxies: true, filter: HTTP}}
  - {{name: EXCLUDED, type: select, proxies: [LOCAL-HTTP], include-all-proxies: true, exclude-filter: LOCAL}}
  - {{name: LEGACY, type: select, proxies: [LOCAL-HTTP], use: [alpha], exclude-filter: LOCAL}}
rules: ['MATCH,ALL']
"
        );
        let mut meow = spawn_meow(home.path(), &config, controller).await;
        for (group, expected) in [
            ("ALL", &["DUP", "LOCAL-HTTP", "SECOND", "PROVIDER-HTTP", "DUP", "Z-HTTP"][..]),
            ("STATIC", &["DUP", "LOCAL-HTTP", "SECOND"]),
            ("DYNAMIC", &["PROVIDER-HTTP", "DUP", "Z-HTTP"]),
            ("EXPLICIT", &["SECOND", "DUP", "LOCAL-HTTP", "SECOND", "PROVIDER-HTTP", "DUP", "Z-HTTP"]),
            ("MIXED", &["SECOND", "DUP", "LOCAL-HTTP", "SECOND", "Z-HTTP", "PROVIDER-HTTP", "DUP"]),
            ("FILTERED", &["PROVIDER-HTTP"]),
            ("EXPANDED", &["SECOND", "LOCAL-HTTP"]),
            ("EXCLUDED", &["DUP", "SECOND"]),
            ("LEGACY", &["LOCAL-HTTP", "PROVIDER-HTTP", "DUP"]),
        ] {
            assert_eq!(group_members(controller, group).await, expected, "{group}");
        }

        let (status, data) = api(controller, "PUT", "/proxies/ALL", r#"{"name":"DUP"}"#).await;
        assert_eq!(status, 204, "{data}");
        tokio::select! {
            accepted = remote.accept() => panic!("selected the provider's duplicate: {accepted:?}"),
            ((), payload) = async { tokio::join!(connect_response(local, b"STATIC"), forwarded_payload(mixed)) } => {
                assert_eq!(payload, b"STATIC");
            }
        }

        write_provider(home.path(), "alpha.yaml", &[("PROVIDER-NEW-HTTP", remote_port), ("DUP", remote_port)]);
        let (status, data) = api(controller, "PUT", "/providers/proxies/alpha", "").await;
        assert_eq!(status, 204, "{data}");
        assert_eq!(group_members(controller, "ALL").await, ["DUP", "LOCAL-HTTP", "SECOND", "PROVIDER-NEW-HTTP", "DUP", "Z-HTTP"]);
        assert_eq!(group_members(controller, "FILTERED").await, ["PROVIDER-NEW-HTTP"]);
        meow.kill().await.unwrap();
    })
    .await
    .expect("meow controller and collision roundtrip timed out");
}

#[tokio::test]
async fn group_include_all_needs_no_provider() {
    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let mixed = loopback::udp_port();
        let (origin, _, _, _) = loopback::echo_origins().await;
        let config = format!(
            "external-controller: 127.0.0.1:{controller}
mixed-port: {mixed}
strict: true
proxies:
  - {{name: STATIC, type: direct}}
proxy-groups:
  - {{name: PICK, type: select, include-all: true, filter: '^STATIC$'}}
rules: ['MATCH,PICK']
"
        );
        let mut meow = spawn_meow(home.path(), &config, controller).await;
        assert_eq!(group_members(controller, "PICK").await, ["STATIC"]);
        let (status, direct) = api(controller, "GET", "/proxies/DIRECT", "").await;
        assert_eq!(status, 200, "{direct}");
        assert_eq!(direct["name"], "DIRECT");
        let (status, data) = api(controller, "PUT", "/proxies/PICK", r#"{"name":"STATIC"}"#).await;
        assert_eq!(status, 204, "{data}");
        loopback::tcp_roundtrip(mixed, origin, false).await.unwrap();
        meow.kill().await.unwrap();
    })
    .await
    .expect("meow static-only controller timed out");
}
