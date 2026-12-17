#![cfg(feature = "listener-mixed")]

#[allow(dead_code)]
#[path = "support/outbound_loopback.rs"]
mod loopback;

use std::fmt::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

use base64::prelude::*;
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

async fn connect_response(listener: &TcpListener, payload: &'static [u8]) {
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

async fn http_connect(port: u16, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap_or_else(|err| panic!("HTTP listener on {port} is unreachable: {err}"));
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("HTTP/1.1 200 "), "{line}");
    while line != "\r\n" {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
    }
    stream.into_inner()
}

async fn echo<const N: usize>(stream: &mut TcpStream, payload: &[u8; N]) -> [u8; N] {
    stream.write_all(payload).await.unwrap();
    let mut reply = [0; N];
    stream.read_exact(&mut reply).await.unwrap();
    reply
}

async fn assert_ports_closed([http, socks, mixed]: [u16; 3]) {
    let connect = |port| TcpStream::connect((Ipv4Addr::LOCALHOST, port));
    let (http_result, socks_result, mixed_result) =
        tokio::join!(connect(http), connect(socks), connect(mixed));
    for (port, result) in [
        (http, http_result),
        (socks, socks_result),
        (mixed, mixed_result),
    ] {
        assert!(result.is_err(), "port {port} still accepts new connections");
    }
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
            tokio::join!(connect_response(&local, b"LOCAL"), forwarded_payload(mixed));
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
            connect_response(&provider, b"PROVIDER"),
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
            ((), payload) = async { tokio::join!(connect_response(&local, b"STATIC"), forwarded_payload(mixed)) } => {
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

#[tokio::test]
async fn inline_provider_filters_and_routes_payload() {
    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let mixed = loopback::udp_port();
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let embedded = format!("{{name: EMBEDDED, type: http, server: 127.0.0.1, port: {port}}}");
        let filtered = format!("{{name: FILTERED, type: http, server: 127.0.0.1, port: {port}}}");
        let config = |payload: &str, strict: bool| {
            format!(
                "external-controller: 127.0.0.1:{controller}
mixed-port: {mixed}
strict: {strict}
proxy-providers:
  feed:
    type: inline
    filter: '^EMBEDDED(?:-DIRECT)?$'
{payload}
proxy-groups:
  - {{name: PICK, type: select, use: [feed]}}
rules: ['MATCH,PICK']
"
            )
        };
        let yaml = config(
            &format!("    payload: [{embedded}, {filtered}, {{name: EMBEDDED-DIRECT, type: direct}}]"),
            true,
        );
        let mut meow = spawn_meow(home.path(), &yaml, controller).await;
        let (status, provider) = api(controller, "GET", "/providers/proxies/feed", "").await;
        assert_eq!(status, 200, "{provider}");
        assert_eq!(provider["vehicleType"], "Inline");
        let provider_members: Vec<_> = provider["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| node["name"].as_str().unwrap())
            .collect();
        assert_eq!(provider_members, ["EMBEDDED", "EMBEDDED-DIRECT"]);
        assert_eq!(group_members(controller, "PICK").await, provider_members);

        let ((), proxied_response) = tokio::join!(
            connect_response(&upstream, b"INLINE"),
            forwarded_payload(mixed)
        );
        assert_eq!(proxied_response, b"INLINE");

        let (origin, _, _, _) = loopback::echo_origins().await;
        for member in ["EMBEDDED-DIRECT", "EMBEDDED"] {
            let body = serde_json::json!({"name": member}).to_string();
            let (status, data) = api(controller, "PUT", "/proxies/PICK", &body).await;
            assert_eq!(status, 204, "{data}");
            if member == "EMBEDDED-DIRECT" {
                loopback::tcp_roundtrip(mixed, origin, false).await.unwrap();
            }
        }

        let config_path = home.path().join("config.yaml");
        let live_config = std::fs::read(&config_path).unwrap();
        for (invalid, diagnosis) in [
            (String::new(), "nonempty 'payload' list"),
            ("    payload: []".into(), "nonempty 'payload' list"),
            (format!("    payload: [{embedded}, {embedded}]"), "duplicate node"),
            ("    payload: [{name: EMBEDDED, type: http}]".into(), "no valid nodes"),
        ] {
            let body = serde_json::json!({"payload": BASE64_STANDARD.encode(config(&invalid, false))})
                .to_string();
            let (bad_reload_status, error) = api(controller, "PUT", "/configs?force=true", &body).await;
            assert_eq!(bad_reload_status, 400, "{invalid:?}: {error}");
            assert!(error["message"].as_str().is_some_and(|message| message.contains(diagnosis)), "{error}");
            assert_eq!(group_members(controller, "PICK").await, provider_members);
            assert!(std::fs::read(&config_path).unwrap() == live_config);
        }

        let ((), response_after_failure) = tokio::join!(
            connect_response(&upstream, b"INLINE"),
            forwarded_payload(mixed)
        );
        assert_eq!(response_after_failure, b"INLINE");

        let next_upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let next_port = next_upstream.local_addr().unwrap().port();
        let replacement = config(
            &format!("    payload: [{{name: EMBEDDED, type: http, server: 127.0.0.1, port: {next_port}}}]"),
            true,
        );
        let body = serde_json::json!({"payload": BASE64_STANDARD.encode(replacement)}).to_string();
        let (status, data) = api(controller, "PUT", "/configs?force=true", &body).await;
        assert_eq!(status, 204, "{data}");
        let ((), response_after_commit) = tokio::join!(
            connect_response(&next_upstream, b"UPDATED"),
            forwarded_payload(mixed)
        );
        assert_eq!(response_after_commit, b"UPDATED");
        meow.kill().await.unwrap();
    })
    .await
    .expect("inline provider acceptance timed out");
}

#[tokio::test]
async fn preflight_names_broken_declared_rule_target() {
    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let mixed = loopback::udp_port();
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let header = format!(
            "external-controller: 127.0.0.1:{controller}\nmixed-port: {mixed}\nstrict: false\n"
        );
        let broken = format!(
            "{header}proxy-providers:
  missing: {{type: file}}
proxy-groups:
  - {{name: PICK, type: select, use: [missing]}}
rules: ['MATCH,PICK']
"
        );
        let candidate_path = home.path().join("candidate.yaml");
        std::fs::write(&candidate_path, &broken).unwrap();
        let command = || {
            let mut child = Command::new(env!("CARGO_BIN_EXE_meow"));
            child
                .arg("-d")
                .arg(home.path())
                .arg("-f")
                .arg(&candidate_path)
                .env("MEOW_RUNTIME_DIR", home.path().join("candidate-runtime"))
                .kill_on_drop(true);
            child
        };
        let config_test = command().arg("-t").output().await.unwrap();
        let stderr = String::from_utf8_lossy(&config_test.stderr);
        assert!(
            !config_test.status.success(),
            "-t accepted the unavailable rules[0] target PICK"
        );
        assert!(
            stderr.contains("rules[0]") && stderr.contains("PICK") && stderr.contains("missing"),
            "{stderr}"
        );

        let cold_start = command().output().await.unwrap();
        let stderr = String::from_utf8_lossy(&cold_start.stderr);
        assert!(
            !cold_start.status.success(),
            "startup accepted the unavailable target"
        );
        assert!(
            stderr.contains("rules[0]") && stderr.contains("PICK"),
            "{stderr}"
        );

        let previous = format!(
            "{header}proxies:
  - {{name: BASE, type: http, server: 127.0.0.1, port: {port}}}
proxy-groups:
  - {{name: UNUSED, type: select, proxies: []}}
rules: ['MATCH,BASE']
"
        );
        let mut meow = spawn_meow(home.path(), &previous, controller).await;
        let config_path = home.path().join("config.yaml");
        let live_config = std::fs::read(&config_path).unwrap();
        let body = serde_json::json!({"payload": BASE64_STANDARD.encode(&broken)}).to_string();
        let (reload_status, error) = api(controller, "PUT", "/configs?force=true", &body).await;
        assert_eq!(reload_status, 400, "{error}");
        let message = error["message"].as_str().unwrap();
        assert!(
            message.contains("rules[0]") && message.contains("PICK") && message.contains("missing"),
            "{message}"
        );
        assert!(std::fs::read(&config_path).unwrap() == live_config);
        let ((), current_reply) = tokio::join!(
            connect_response(&upstream, b"OLD"),
            forwarded_payload(mixed)
        );
        assert_eq!(current_reply, b"OLD");

        let empty = format!(
            "{header}proxy-providers:
  window: {{type: file, path: window.yaml}}
proxy-groups:
  - {{name: PICK, type: select, use: [window]}}
rules: ['MATCH,PICK']
"
        );
        std::fs::write(&candidate_path, &empty).unwrap();
        std::fs::write(home.path().join("window.yaml"), "proxies: []\n").unwrap();
        let config_test = command().arg("-t").output().await.unwrap();
        assert!(
            config_test.status.success(),
            "a usable provider in an empty refresh window: {config_test:?}"
        );
        let body = serde_json::json!({"payload": BASE64_STANDARD.encode(empty)}).to_string();
        let (status, data) = api(controller, "PUT", "/configs", &body).await;
        assert_eq!(status, 204, "{data}");
        write_provider(home.path(), "window.yaml", &[("RECOVERED", port)]);
        let (status, data) = api(controller, "PUT", "/providers/proxies/window", "").await;
        assert_eq!(status, 204, "{data}");
        assert_eq!(group_members(controller, "PICK").await, ["RECOVERED"]);
        let ((), reply) = tokio::join!(
            connect_response(&upstream, b"REFRESHED"),
            forwarded_payload(mixed)
        );
        assert_eq!(reply, b"REFRESHED");
        meow.kill().await.unwrap();
    })
    .await
    .expect("declared rule target preflight timed out");
}

#[tokio::test]
async fn managed_core_accepts_host_payload_and_rejects_file_override() {
    timeout(loopback::DEADLINE, async {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let outside = root.path().join("outside");
        std::fs::create_dir(&home).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let controller = loopback::tcp_port();
        let mixed = loopback::udp_port();
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        write_provider(&home, "boot.yaml", &[("BOOT", port)]);
        write_provider(&home, "nodes.yaml", &[("INLINE", port)]);
        write_provider(&outside, "nodes.yaml", &[("OUTSIDE", port)]);
        let config = |path: &Path| {
            let path = serde_json::to_string(path).unwrap();
            format!(
                "external-controller: 127.0.0.1:{controller}
mixed-port: {mixed}
strict: true
proxy-providers:
  nodes: {{type: file, path: {path}}}
proxy-groups:
  - {{name: PICK, type: select, use: [nodes]}}
rules: ['MATCH,PICK']
"
            )
        };
        let managed_command = || {
            let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
            command
                .arg("--managed-desktop")
                .arg("-d")
                .arg(&home)
                .env("MEOW_RUNTIME_DIR", home.join("runtime"))
                .env("SKIP_SAFE_PATH_CHECK", "1")
                .env("SAFE_PATHS", &outside)
                .kill_on_drop(true);
            command
        };
        let startup = config(Path::new("boot.yaml"));
        let host_config = home.join("host.yaml");
        std::fs::write(&host_config, &startup).unwrap();
        let output = managed_command().arg("-f").arg(&host_config).arg("-t").output().await.unwrap();
        assert!(output.status.success(), "{output:?}");
        let mut command = managed_command();
        command.arg("--config-string").arg(BASE64_STANDARD.encode(&startup));
        let mut meow = loopback::spawn_command(command, &home, controller).await;
        assert_eq!(group_members(controller, "PICK").await, ["BOOT"]);

        let payload = BASE64_STANDARD.encode(config(Path::new("nodes.yaml")));
        let body = serde_json::json!({"payload": payload}).to_string();
        let (inline_status, reply) = api(controller, "PUT", "/configs", &body).await;
        assert_eq!(inline_status, 204, "{reply}");
        assert_eq!(group_members(controller, "PICK").await, ["INLINE"]);

        let outside_nodes = outside.join("nodes.yaml");
        let outside_config = outside.join("config.yaml");
        std::fs::write(&outside_config, config(&outside_nodes)).unwrap();
        for body in [
            serde_json::json!({"path": outside_config}),
            serde_json::json!({"path": outside_config, "payload": payload}),
            serde_json::json!({}),
        ] {
            let (file_status, error) = api(controller, "PUT", "/configs?force=true", &body.to_string()).await;
            assert!(matches!(file_status, 400 | 403), "{error}");
        }

        #[cfg(windows)]
        {
            let name = root.path().file_name().unwrap().to_string_lossy();
            let pipe_path = format!(r"\\.\pipe\meow-f4-config-{name}");
            let pipe = tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .create(&pipe_path)
                .unwrap();
            let body = serde_json::json!({"path": pipe_path}).to_string();
            let (file_status, read_outside_home) = tokio::select! {
                (status, _) = api(controller, "PUT", "/configs", &body) => (status, 0),
                connected = pipe.connect() => {
                    connected.unwrap();
                    (0, 1)
                }
            };
            assert_eq!(read_outside_home, 0);
            assert!(matches!(file_status, 400 | 403));
        }

        let outside_payload = serde_json::json!({"payload": BASE64_STANDARD.encode(config(&outside_nodes))}).to_string();
        let (status, error) = api(controller, "PUT", "/configs", &outside_payload).await;
        assert_eq!(status, 400, "{error}");
        assert!(error["message"].as_str().unwrap().contains("escapes the provider directory"));

        let link = home.join("linked.yaml");
        #[cfg(unix)]
        let link_result = std::os::unix::fs::symlink(&outside_nodes, &link);
        #[cfg(windows)]
        let link_result = std::os::windows::fs::symlink_file(&outside_nodes, &link);
        #[cfg(any(unix, windows))]
        match link_result {
            Ok(()) => {
                let body = serde_json::json!({"payload": BASE64_STANDARD.encode(config(Path::new("linked.yaml")))}).to_string();
                let (status, error) = api(controller, "PUT", "/configs", &body).await;
                assert_eq!(status, 400, "{error}");
                assert!(error["message"].as_str().unwrap().contains("via a symlink"));
            }
            #[cfg(windows)]
            Err(error) if error.raw_os_error() == Some(1314) => {
                eprintln!("creating a symlink requires a Windows token with symlink privileges");
            }
            Err(error) => panic!("failed to create symlink fixture: {error}"),
        }

        let ((), served_body) = tokio::join!(connect_response(&upstream, b"INLINE"), forwarded_payload(mixed));
        assert_eq!(served_body, b"INLINE");
        assert!(!home.join("config.yaml").exists());
        meow.kill().await.unwrap();
    })
    .await
    .expect("managed config source validation timed out");
}

#[tokio::test]
async fn managed_core_skips_external_ui_download() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let ui_dir = home.path().join("ext-ui");
        let ui_server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let ui_port = ui_server.local_addr().unwrap().port();
        let requested = Arc::new(AtomicBool::new(false));
        let requested_task = Arc::clone(&requested);
        let ui_accept = tokio::spawn(async move {
            if let Ok((_stream, _)) = ui_server.accept().await {
                requested_task.store(true, Ordering::SeqCst);
            }
        });

        let controller = loopback::tcp_port();
        let yaml = format!(
            "external-controller: 127.0.0.1:{controller}
external-ui: {}
external-ui-url: http://127.0.0.1:{ui_port}/ui.zip
rules: ['MATCH,DIRECT']
",
            serde_json::to_string(&ui_dir).unwrap()
        );
        let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
        command
            .arg("--managed-desktop")
            .arg("-d")
            .arg(home.path())
            .arg("--config-string")
            .arg(BASE64_STANDARD.encode(&yaml))
            .env("MEOW_RUNTIME_DIR", home.path().join("runtime"))
            .kill_on_drop(true);
        let mut meow = loopback::spawn_command(command, home.path(), controller).await;

        let (status, _) = api(controller, "GET", "/version", "").await;
        assert_eq!(status, 200);
        assert!(
            !requested.load(Ordering::SeqCst),
            "managed desktop must never contact external-ui-url"
        );
        assert!(
            !ui_dir.exists(),
            "managed desktop must not create external-ui dir"
        );

        ui_accept.abort();
        meow.kill().await.unwrap();
    })
    .await
    .expect("managed external-ui download guard timed out");
}

#[tokio::test]
async fn put_configs_accepts_yaml_and_base64() {
    use std::io::Write as _;

    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let mixed = loopback::udp_port();
        let raw_peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let file_peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let encoded_peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let header = format!(
            "external-controller: 127.0.0.1:{controller}\nmixed-port: {mixed}\nstrict: true\n"
        );
        let config = |peer: &TcpListener| {
            let port = peer.local_addr().unwrap().port();
            format!(
                "{header}proxies:
  - {{name: TARGET, type: http, server: 127.0.0.1, port: {port}}}
rules: ['MATCH,TARGET']
"
            )
        };
        let startup = format!("{header}rules: ['MATCH,DIRECT']\n");
        let mut meow = spawn_meow(home.path(), &startup, controller).await;

        let yaml = config(&raw_peer);
        let body = serde_json::json!({"payload": yaml}).to_string();
        let (raw_yaml_status, error) = api(controller, "PUT", "/configs", &body).await;
        assert_eq!(raw_yaml_status, 204, "{error}");
        let ((), reply) = tokio::join!(
            connect_response(&raw_peer, b"YAML"),
            forwarded_payload(mixed)
        );
        assert_eq!(reply, b"YAML");

        let explicit_file = home.path().join("replacement.yaml");
        std::fs::write(&explicit_file, config(&file_peer)).unwrap();
        let base64_config = BASE64_STANDARD.encode(config(&encoded_peer));
        let body = serde_json::json!({"path": explicit_file, "payload": base64_config}).to_string();
        let (status, error) = api(controller, "PUT", "/configs", &body).await;
        assert_eq!(status, 204, "{error}");
        let ((), reply) = tokio::join!(
            connect_response(&file_peer, b"FILE"),
            forwarded_payload(mixed)
        );
        assert_eq!(reply, b"FILE");

        let body = serde_json::json!({"payload": base64_config}).to_string();
        let (base64_status, error) = api(controller, "PUT", "/configs", &body).await;
        assert_eq!(base64_status, 204, "{error}");
        let ((), reply) = tokio::join!(
            connect_response(&encoded_peer, b"BASE64"),
            forwarded_payload(mixed)
        );
        assert_eq!(reply, b"BASE64");

        #[allow(deprecated, reason = "the CLI accepts classic X25519 age envelopes")]
        let public_key = age::x25519::Identity::generate().to_public();
        let mut armor =
            age::armor::ArmoredWriter::wrap_output(Vec::new(), age::armor::Format::AsciiArmor)
                .unwrap();
        let mut writer =
            age::Encryptor::with_recipients(std::iter::once(&public_key as &dyn age::Recipient))
                .unwrap()
                .wrap_output(&mut armor)
                .unwrap();
        writer.write_all(yaml.as_bytes()).unwrap();
        writer.finish().unwrap();
        let armored = String::from_utf8(armor.finish().unwrap()).unwrap();
        let config_path = home.path().join("config.yaml");
        let committed = std::fs::read(&config_path).unwrap();
        for (invalid, diagnosis) in [
            ("proxies: [".to_owned(), "config parse error"),
            ("not a configuration!".to_owned(), "config parse error"),
            (BASE64_STANDARD.encode([0xff]), "not valid UTF-8"),
            (BASE64_STANDARD.encode(&armored), "must be decrypted"),
            (armored, "must be decrypted"),
        ] {
            let body = serde_json::json!({"payload": invalid}).to_string();
            let (invalid_status, error) =
                api(controller, "PUT", "/configs?force=true", &body).await;
            assert_eq!(invalid_status, 400, "{error}");
            assert!(
                error["message"].as_str().unwrap().contains(diagnosis),
                "{error}"
            );
            assert!(std::fs::read(&config_path).unwrap() == committed);
        }

        let ((), fallback_reply) = tokio::join!(
            connect_response(&encoded_peer, b"BASE64"),
            forwarded_payload(mixed)
        );
        assert_eq!(fallback_reply, b"BASE64");
        meow.kill().await.unwrap();
    })
    .await
    .expect("controller config payload validation timed out");
}

#[tokio::test]
async fn empty_put_reloads_persisted_config_without_overwriting_age() {
    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let mixed = loopback::udp_port();
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let header = format!(
            "external-controller: 127.0.0.1:{controller}\nmixed-port: {mixed}\nstrict: true\n"
        );
        let startup = format!("{header}rules: ['MATCH,DIRECT']\n");
        let mut meow = spawn_meow(home.path(), &startup, controller).await;
        let path = home.path().join("config.yaml");
        let updated = format!(
            "\u{feff}{header}proxies:
  - {{name: UPDATED, type: http, server: 127.0.0.1, port: {port}}}
rules: ['MATCH,UPDATED']
"
        );
        std::fs::write(&path, &updated).unwrap();
        let (unknown_status, error) =
            api(controller, "PUT", "/configs", r#"{"unknown": true}"#).await;
        assert_eq!(unknown_status, 400, "{error}");
        let (file_reload_status, reply) = api(controller, "PUT", "/configs", "{}").await;
        assert_eq!(file_reload_status, 204, "{reply}");
        let ((), routed_reply) = tokio::join!(
            connect_response(&upstream, b"UPDATED"),
            forwarded_payload(mixed)
        );
        assert_eq!(routed_reply, b"UPDATED");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), updated);
        meow.kill().await.unwrap();

        for managed in [true, false] {
            let home = tempfile::tempdir().unwrap();
            let controller = loopback::tcp_port();
            let startup =
                format!("external-controller: 127.0.0.1:{controller}\nrules: ['MATCH,DIRECT']\n");
            let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
            command.arg("-d").arg(home.path());
            let expected = if managed {
                let path = home.path().join("managed.yaml");
                std::fs::write(&path, startup).unwrap();
                command.arg("--managed-desktop").arg("-f").arg(path);
                "managed desktop requires a config payload"
            } else {
                command
                    .arg("--config-string")
                    .arg(BASE64_STANDARD.encode(startup));
                "no backing config file"
            };
            let mut meow = loopback::spawn_command(command, home.path(), controller).await;
            let (managed_or_ephemeral_status, reply) =
                api(controller, "PUT", "/configs?force=true", "{}").await;
            assert!(managed_or_ephemeral_status >= 400, "{reply}");
            assert!(
                reply["message"].as_str().unwrap().contains(expected),
                "{reply}"
            );
            meow.kill().await.unwrap();
        }

        #[cfg(feature = "age")]
        {
            use age::secrecy::ExposeSecret as _;
            use std::io::Write as _;

            let home = tempfile::tempdir().unwrap();
            let controller = loopback::tcp_port();
            let startup =
                format!("external-controller: 127.0.0.1:{controller}\nrules: ['MATCH,DIRECT']\n");
            let key = age::pq::Identity::generate();
            let public_key = key.to_public();
            let encryptor = age::Encryptor::with_recipients(std::iter::once(
                &public_key as &dyn age::Recipient,
            ))
            .unwrap();
            let mut writer = encryptor.wrap_output(Vec::new()).unwrap();
            writer.write_all(startup.as_bytes()).unwrap();
            let age_bytes_before = writer.finish().unwrap();
            let path = home.path().join("config.age");
            std::fs::write(&path, &age_bytes_before).unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
            command
                .arg("-d")
                .arg(home.path())
                .arg("-f")
                .arg(&path)
                .env("CLASH_AGE_SECRET_KEY", key.to_string().expose_secret());
            let mut meow = loopback::spawn_command(command, home.path(), controller).await;
            let (status, error) = api(controller, "PUT", "/configs?force=true", "{}").await;
            assert!(matches!(status, 400 | 403), "{error}");
            assert!(
                error["message"].as_str().unwrap().contains("age-protected"),
                "{error}"
            );
            let age_bytes_after = std::fs::read(&path).unwrap();
            assert_eq!(age_bytes_after, age_bytes_before);

            std::fs::write(&path, &startup).unwrap();
            let (status, error) = api(controller, "PUT", "/configs", "{}").await;
            assert!(matches!(status, 400 | 403), "{error}");
            assert!(
                error["message"].as_str().unwrap().contains("age-protected"),
                "{error}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), startup);
            meow.kill().await.unwrap();
        }
    })
    .await
    .expect("empty config reload validation timed out");
}

#[tokio::test]
async fn patch_tcp_ports_prebinds_and_rolls_back_on_conflict() {
    let home = tempfile::tempdir().unwrap();
    timeout(loopback::DEADLINE, async {
        let reserved =
            std::array::from_fn(|_| std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
        let [controller, old_http, old_socks, old_mixed, http, socks, mixed] =
            reserved.map(|listener| listener.local_addr().unwrap().port());
        let (target, _, _, _) = loopback::echo_origins().await;
        let yaml = format!(
            "external-controller: 127.0.0.1:{controller}\nport: {old_http}\n\
             socks-port: {old_socks}\nmixed-port: {old_mixed}\n\
             allow-lan: true\nbind-address: 127.0.0.1\nmode: rule\n\
             tun: {{enable: false, mtu: 1400}}\nrules: ['MATCH,DIRECT']\n"
        );
        let mut meow = spawn_meow(home.path(), &yaml, controller).await;
        let (mut old_stream, reply) = loopback::socks_request(old_mixed, 1, target).await;
        assert_eq!(reply[1], 0);
        assert_eq!(&echo(&mut old_stream, b"BEFORE").await, b"BEFORE");

        let patch =
            async |body: Value| api(controller, "PATCH", "/configs", &body.to_string()).await;
        let (patch_status, reply) = patch(serde_json::json!({
            "port": http,
            "socks-port": socks,
            "mixed-port": mixed,
            "mode": "direct",
            "tun": {"enable": false, "mtu": 1420}
        }))
        .await;
        assert_eq!(patch_status, 204, "{reply}");
        let mut http_stream = http_connect(http, target).await;
        let (mut socks_stream, reply) = loopback::socks_request(socks, 1, target).await;
        assert_eq!(reply[1], 0);
        let (mut mixed_stream, reply) = loopback::socks_request(mixed, 1, target).await;
        assert_eq!(reply[1], 0);
        let new_port_replies = [
            echo(&mut http_stream, b"H").await,
            echo(&mut socks_stream, b"S").await,
            echo(&mut mixed_stream, b"M").await,
        ];
        assert_eq!(new_port_replies, [*b"H", *b"S", *b"M"]);
        assert_eq!(&echo(&mut old_stream, b"REBOUND").await, b"REBOUND");
        assert_ports_closed([old_http, old_socks, old_mixed]).await;

        let (_, config_before_conflict) = api(controller, "GET", "/configs", "").await;
        for (key, value) in [("port", http), ("socks-port", socks), ("mixed-port", mixed)] {
            assert_eq!(config_before_conflict[key], value);
        }
        assert_eq!(config_before_conflict["allow-lan"], true);
        assert_eq!(config_before_conflict["bind-address"], "127.0.0.1");
        assert_eq!(config_before_conflict["mode"], "direct");
        assert_eq!(config_before_conflict["tun"]["enable"], false);
        assert_eq!(config_before_conflict["tun"]["mtu"], 1420);
        let (_, listeners_before_conflict) = api(controller, "GET", "/listeners", "").await;
        assert_eq!(listeners_before_conflict.as_array().unwrap().len(), 3);
        for port in [http, socks, mixed] {
            assert!(listeners_before_conflict
                .as_array()
                .unwrap()
                .iter()
                .any(|listener| listener["port"] == port));
        }

        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let busy = held.local_addr().unwrap().port();
        let vacant = loopback::tcp_port();
        let (conflict_status, rejected) = patch(serde_json::json!({
            "mixed-port": vacant,
            "port": busy,
            "mode": "global",
            "tun": {"enable": false, "mtu": 1460}
        }))
        .await;
        assert_eq!(conflict_status, 409, "{rejected}");
        assert!(rejected["message"]
            .as_str()
            .unwrap()
            .contains(&busy.to_string()));
        let (_, config_after_conflict) = api(controller, "GET", "/configs", "").await;
        assert_eq!(config_after_conflict, config_before_conflict);
        let (_, listeners_after_conflict) = api(controller, "GET", "/listeners", "").await;
        assert_eq!(listeners_after_conflict, listeners_before_conflict);
        drop(
            TcpListener::bind((Ipv4Addr::LOCALHOST, vacant))
                .await
                .unwrap(),
        );
        let old_stream_reply = echo(&mut old_stream, b"STILL-OPEN").await;
        assert_eq!(&old_stream_reply, b"STILL-OPEN");
        let mut after_conflict = http_connect(mixed, target).await;
        assert_eq!(&echo(&mut after_conflict, b"MIXED").await, b"MIXED");

        let (status, rejected) = patch(serde_json::json!({
            "mixed-port": vacant,
            "skip-auth-prefixes": ["127.0.0.0/8"],
            "mode": "global"
        }))
        .await;
        assert_eq!(status, 409, "{rejected}");
        let message = rejected["message"].as_str().unwrap();
        assert!(
            message.contains("skip-auth-prefixes") && message.contains("restart"),
            "{message}"
        );
        let (_, config_after_rejection) = api(controller, "GET", "/configs", "").await;
        assert_eq!(config_after_rejection, config_before_conflict);

        let (status, reply) = patch(serde_json::json!({
            "socks-port": 0,
            "mixed-port": null,
            "skip-auth-prefixes": [],
            "sniffing": false
        }))
        .await;
        assert_eq!(status, 204, "{reply}");
        let (_, after_partial_disable) = api(controller, "GET", "/configs", "").await;
        assert_eq!(after_partial_disable["port"], http);
        assert_eq!(after_partial_disable["socks-port"], 0);
        assert_eq!(after_partial_disable["mixed-port"], mixed);
        let (status, reply) = patch(serde_json::json!({"port": 0, "mixed-port": 0})).await;
        assert_eq!(status, 204, "{reply}");
        let (_, after_disable) = api(controller, "GET", "/listeners", "").await;
        assert_eq!(after_disable, serde_json::json!([]));
        assert_ports_closed([http, socks, mixed]).await;
        assert_eq!(&echo(&mut http_stream, b"DRAINING").await, b"DRAINING");
        assert_eq!(&echo(&mut socks_stream, b"DRAINING").await, b"DRAINING");
        assert_eq!(&echo(&mut mixed_stream, b"DRAINING").await, b"DRAINING");
        meow.kill().await.unwrap();
    })
    .await
    .unwrap_or_else(|err| {
        panic!(
            "TCP listeners must rebind, roll back and drain promptly: {err}\n{}",
            std::fs::read_to_string(home.path().join("process.log")).unwrap_or_default()
        )
    });
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn managed_geodata_keeps_resources_in_owned_root() {
    use meow_rules::mrs_parser::{write_geosite_mrs, GeositePayload};
    #[cfg(unix)]
    use std::os::unix::fs::symlink as link_file;
    #[cfg(windows)]
    use std::os::windows::fs::symlink_file as link_file;

    timeout(loopback::DEADLINE, async {
        let workspace = tempfile::tempdir().unwrap();
        let home = workspace.path().join("owned");
        let other = workspace.path().join("other");
        let relative = Path::new("resources/sites.mrs");
        let owned = home.join(relative);
        let outside = other.join("sites.mrs");
        std::fs::create_dir_all(owned.parent().unwrap()).unwrap();
        std::fs::create_dir(&other).unwrap();
        let geosite = |domain: &str| {
            write_geosite_mrs(&GeositePayload {
                categories: vec![("f4-test".into(), vec![domain.into()])],
            })
            .unwrap()
        };
        let original = geosite("original.example");
        let updated = geosite("updated.example");
        std::fs::write(&owned, &original).unwrap();
        std::fs::write(&outside, &original).unwrap();
        let source = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let source_addr = source.local_addr().unwrap();
        let controller = loopback::tcp_port();
        let document = |path: &Path| {
            serde_json::json!({
                "external-controller": format!("127.0.0.1:{controller}"),
                "geodata": {
                    "geosite-path": path,
                    "proxy": "DIRECT",
                    "url": {"geosite": format!("http://{source_addr}/geosite")}
                },
                "rules": ["GEOSITE,f4-test,REJECT", "MATCH,DIRECT"]
            })
        };
        let command = |config: &Value, managed: bool| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
            command
                .arg("-d")
                .arg(&home)
                .arg("--config-string")
                .arg(BASE64_STANDARD.encode(config.to_string()))
                .current_dir(&other)
                .env("MEOW_RUNTIME_DIR", home.join("runtime"))
                .env("SAFE_PATHS", &other)
                .env("SKIP_SAFE_PATH_CHECK", "1")
                .kill_on_drop(true);
            if managed {
                command.arg("--managed-desktop");
            }
            command
        };
        let validate = async |config: &Value, managed| {
            command(config, managed).arg("-t").output().await.unwrap()
        };
        let outside_doc = document(&outside);
        let unmanaged = validate(&outside_doc, false).await;
        assert!(unmanaged.status.success(), "{unmanaged:?}");
        let escaped = validate(&outside_doc, true).await;
        assert!(
            !escaped.status.success(),
            "managed startup accepted an external GeoSite resource"
        );
        assert!(
            String::from_utf8_lossy(&escaped.stderr).contains("geosite-path"),
            "{escaped:?}"
        );
        let relative_doc = document(relative);
        for config in [&relative_doc, &document(&owned.canonicalize().unwrap())] {
            let output = validate(config, true).await;
            assert!(output.status.success(), "{output:?}");
        }
        for key in ["mmdb-path", "asn-path"] {
            let mut config = relative_doc.clone();
            config["geodata"][key] = serde_json::json!(&outside);
            let output = validate(&config, true).await;
            assert!(!output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(key));
        }

        let mut meow =
            loopback::spawn_command(command(&relative_doc, true), &home, controller).await;
        let preview = async || {
            let (status, reply) = api(
                controller,
                "POST",
                "/rules/preview",
                r#"{"host":"updated.example","port":443,"network":"tcp"}"#,
            )
            .await;
            assert_eq!(status, 200, "{reply}");
            reply["policy"].clone()
        };
        assert_eq!(preview().await, "DIRECT");

        let request_db = async || {
            let (socket, _) = source.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("GET /geosite "));
            while line != "\r\n" {
                line.clear();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
            }
            socket
        };
        let send_db = async |mut socket: BufReader<TcpStream>, bytes: &[u8]| {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            socket.write_all(header.as_bytes()).await.unwrap();
            socket.write_all(bytes).await.unwrap();
        };
        let serve = async { send_db(request_db().await, &updated).await };
        let ((), (status, reply)) =
            tokio::join!(serve, api(controller, "POST", "/configs/geo", ""));
        assert_eq!(status, 204, "{reply}");
        assert_eq!(std::fs::read(&owned).unwrap(), updated);
        assert_eq!(preview().await, "REJECT");

        let change = async |candidate: &Value| {
            let payload = serde_json::json!({"payload": candidate.to_string()});
            let (status, reply) = api(
                controller,
                "PUT",
                "/configs?force=true",
                &payload.to_string(),
            )
            .await;
            assert_eq!(status, 400, "{reply}");
            assert!(reply["message"].as_str().unwrap().contains("geosite-path"));
        };
        change(&outside_doc).await;
        change(&document(Path::new("../other/sites.mrs"))).await;

        let link = home.join("geosite.mrs");
        match link_file(&outside, &link) {
            Ok(()) => {
                change(&document(&link)).await;
                let mut defaults = relative_doc.clone();
                defaults["geodata"]
                    .as_object_mut()
                    .unwrap()
                    .remove("geosite-path");
                change(&defaults).await;

                let change_during_refresh = async {
                    let socket = request_db().await;
                    std::fs::rename(&owned, owned.with_extension("previous")).unwrap();
                    link_file(&outside, &owned).unwrap();
                    send_db(socket, &geosite("denied.example")).await;
                };
                let ((), (status, reply)) = tokio::join!(
                    change_during_refresh,
                    api(controller, "POST", "/configs/geo", "")
                );
                assert_eq!(status, 500, "{reply}");
                assert!(reply["message"]
                    .as_str()
                    .unwrap()
                    .contains("managed resource directory"));
                let (status, reply) = api(controller, "POST", "/configs/geo", "").await;
                assert_eq!(status, 500, "{reply}");
                assert!(reply["message"].as_str().unwrap().contains("geosite-path"));
            }
            #[cfg(windows)]
            Err(error) if error.raw_os_error() == Some(1314) => {
                eprintln!("creating a symlink requires a Windows token with symlink privileges");
            }
            Err(error) => panic!("failed to create GeoData symlink fixture: {error}"),
        }
        assert_eq!(preview().await, "REJECT");
        assert_eq!(std::fs::read(&outside).unwrap(), original);
        meow.kill().await.unwrap();
    })
    .await
    .expect("managed GeoData verification timed out");
}

#[cfg(all(feature = "ss", feature = "ss-obfs"))]
#[tokio::test]
async fn managed_external_plugin_cannot_spawn() {
    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let executable = home
            .path()
            .join(format!("sip003-probe{}", std::env::consts::EXE_SUFFIX));
        let marker = home.path().join("plugin-started");
        let controller = loopback::tcp_port();
        let mut external = serde_json::json!({
            "strict": true,
            "external-controller": format!("127.0.0.1:{controller}"),
            "proxies": [{
                "name": "SIP003",
                "type": "ss",
                "server": "127.0.0.1",
                "port": 1234,
                "cipher": "aes-128-gcm",
                "password": "fixture",
                "plugin": executable
            }],
            "rules": ["MATCH,SIP003"]
        });
        let command = |config: &Value| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
            command
                .arg("-d")
                .arg(home.path())
                .arg("--config-string")
                .arg(BASE64_STANDARD.encode(config.to_string()))
                .env("MEOW_RUNTIME_DIR", home.path().join("runtime"))
                .env("MEOW_TEST_SIP003_MARKER", &marker)
                .kill_on_drop(true);
            command
        };
        let assert_rejected = |output: std::process::Output| {
            assert!(
                !output.status.success(),
                "disabled SIP003 plugin was accepted"
            );
            let detail = [output.stdout, output.stderr].concat();
            let detail = String::from_utf8_lossy(&detail);
            assert!(detail.contains("external plugins are disabled"), "{detail}");
        };
        let ordinary = command(&external).arg("-t").output().await.unwrap();
        assert!(ordinary.status.success(), "{ordinary:?}");
        let managed = command(&external)
            .args(["--managed-desktop", "-t"])
            .output()
            .await
            .unwrap();
        assert_rejected(managed);
        let disabled = command(&external)
            .args(["--no-external-plugins", "-t"])
            .output()
            .await
            .unwrap();
        assert_rejected(disabled);
        assert!(!marker.exists());

        let source = home.path().join("sip003_probe.rs");
        std::fs::write(
            &source,
            r#"fn main() -> std::io::Result<()> {
    assert!(std::env::var_os("SS_LOCAL_PORT").is_some());
    let marker = std::env::var_os("MEOW_TEST_SIP003_MARKER").unwrap();
    std::fs::write(std::path::PathBuf::from(marker), b"started")
}
"#,
        )
        .unwrap();
        let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let built = Command::new(compiler)
            .arg(&source)
            .arg("-o")
            .arg(&executable)
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(built.status.success(), "{built:?}");

        let managed = command(&external)
            .arg("--managed-desktop")
            .output()
            .await
            .unwrap();
        assert_rejected(managed);
        let disabled = command(&external)
            .arg("--no-external-plugins")
            .output()
            .await
            .unwrap();
        assert_rejected(disabled);

        let mut builtin = external.clone();
        builtin["proxies"][0]["plugin"] = serde_json::json!("obfs");
        builtin["proxies"][0]["plugin-opts"] = serde_json::json!({"mode": "http"});
        let mut builtin_command = command(&builtin);
        builtin_command.arg("--managed-desktop");
        let mut meow = loopback::spawn_command(builtin_command, home.path(), controller).await;
        let (status, live) = api(controller, "GET", "/proxies/SIP003", "").await;
        assert_eq!(status, 200, "{live}");

        let mut provider = builtin.clone();
        let mut node = external["proxies"][0].clone();
        node["name"] = serde_json::json!("UPLOADED");
        provider["proxy-providers"] = serde_json::json!({
            "uploaded": {"type": "inline", "allow-external-plugin": true, "payload": [node]}
        });
        provider["proxy-groups"] = serde_json::json!([
            {"name": "PICK", "type": "select", "proxies": ["SIP003"], "use": ["uploaded"]}
        ]);
        provider["rules"] = serde_json::json!(["MATCH,PICK"]);
        let mut default_provider_policy = provider.clone();
        default_provider_policy["proxy-providers"]["uploaded"]
            .as_object_mut()
            .unwrap()
            .remove("allow-external-plugin");
        for (candidate, expected) in [
            (&external, "not allowed via PUT /configs"),
            (&provider, "not allowed via PUT /configs"),
            (&default_provider_policy, "external plugins are disabled"),
        ] {
            let payload = serde_json::json!({"payload": candidate.to_string()});
            let (status, error) = api(controller, "PUT", "/configs", &payload.to_string()).await;
            assert_eq!(status, 400, "{error}");
            let msg = error["message"].as_str().unwrap();
            assert!(msg.contains(expected), "expected {expected:?} in {msg:?}");
        }
        let (status, after) = api(controller, "GET", "/proxies/SIP003", "").await;
        assert_eq!(status, 200, "{after}");
        assert_eq!(after["type"], live["type"]);
        assert!(
            !marker.exists(),
            "a managed request executed the SIP003 probe"
        );
        meow.kill().await.unwrap();

        // Confirm the same fixture leaves a marker when ordinary startup
        // permits the plugin. It exits as soon as it writes the marker.
        let ordinary_controller = loopback::tcp_port();
        external["external-controller"] =
            serde_json::json!(format!("127.0.0.1:{ordinary_controller}"));
        let mut ordinary =
            loopback::spawn_command(command(&external), home.path(), ordinary_controller).await;
        loop {
            if std::fs::read(&marker).is_ok_and(|value| value == b"started") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        ordinary.kill().await.unwrap();
    })
    .await
    .expect("SIP003 process policy verification timed out");
}

#[cfg(all(target_os = "linux", target_env = "gnu", feature = "dns-encrypted"))]
#[tokio::test]
#[ignore = "requires an isolated Linux guest with a private mount namespace"]
async fn managed_linux_health_and_dns_share_trust_without_bypass() {
    use meow_transport::tls::server::{TlsServer, TlsServerConfig};
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, KeyUsagePurpose,
    };
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::time::Duration;

    fn authority(name: &str) -> (Certificate, KeyPair) {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate().unwrap();
        (params.self_signed(&key).unwrap(), key)
    }

    fn acceptor(issuer: &(Certificate, KeyPair), subject: &str) -> TlsServer {
        let mut params = CertificateParams::new(vec![subject.into()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate().unwrap();
        let leaf = params.signed_by(&key, &issuer.0, &issuer.1).unwrap();
        TlsServer::new(&TlsServerConfig {
            certificate_chain_pem: [leaf.pem(), issuer.0.pem()].concat().into_bytes(),
            private_key_pem: key.serialize_pem().into_bytes(),
            alpn: vec!["dot".into(), "http/1.1".into()],
        })
        .unwrap()
    }

    async fn serve(socket: Box<dyn meow_transport::Stream>) -> std::io::Result<()> {
        let mut socket = BufReader::new(socket);
        if matches!(socket.fill_buf().await?.first(), Some(b'G' | b'H')) {
            let mut line = String::new();
            while socket.read_line(&mut line).await? != 0 && line != "\r\n" {
                line.clear();
            }
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await?;
        } else {
            let size = socket.read_u16().await?;
            let mut query = vec![0; usize::from(size)];
            socket.read_exact(&mut query).await?;
            let mut name_end = 12;
            loop {
                let length = *query
                    .get(name_end)
                    .ok_or_else(|| std::io::Error::other("incomplete TXT fixture question"))?;
                name_end += 1 + usize::from(length);
                if length == 0 {
                    break;
                }
            }
            let question = query
                .get(12..name_end + 4)
                .ok_or_else(|| std::io::Error::other("incomplete TXT fixture question fields"))?;
            let mut response = query[..2].to_vec();
            response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            response.extend_from_slice(question);
            response.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, 4, 3]);
            response.extend_from_slice(b"C10");
            socket.write_u16(response.len().try_into().unwrap()).await?;
            socket.write_all(&response).await?;
        }
        socket.shutdown().await
    }

    async fn listen(tls: TlsServer) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&connections);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::Relaxed);
                let tls = tls.clone();
                tokio::spawn(async move {
                    if let Ok(socket) = tls.accept(Box::new(socket)).await {
                        serve(socket).await.unwrap();
                    }
                });
            }
        });
        (address, connections)
    }

    timeout(Duration::from_secs(30), async {
        let directory = tempfile::tempdir().unwrap();
        let local = directory.path().join("local");
        let certs = directory.path().join("certs");
        let hooks = directory.path().join("hooks");
        for path in [&local, &certs, &hooks] {
            std::fs::create_dir(path).unwrap();
        }
        let trusted_ca = authority("Meow C10 registered root");
        let unknown = authority("Meow C10 unregistered root");
        std::fs::write(local.join("meow-c10.crt"), trusted_ca.0.pem()).unwrap();
        let registered = Command::new("update-ca-certificates")
            .arg("--localcertsdir")
            .arg(&local)
            .arg("--etccertsdir")
            .arg(&certs)
            .arg("--hooksdir")
            .arg(&hooks)
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(registered.status.success(), "{registered:?}");
        assert!(std::fs::read_to_string(certs.join("ca-certificates.crt"))
            .unwrap()
            .contains(trusted_ca.0.pem().trim()));

        let (trusted, _) = listen(acceptor(&trusted_ca, "127.0.0.1")).await;
        let (untrusted, untrusted_connections) = listen(acceptor(&unknown, "127.0.0.1")).await;
        let (mismatch, mismatch_connections) =
            listen(acceptor(&trusted_ca, "mismatch.example")).await;
        let dead = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((socket, _)) = dead.accept().await {
                drop(socket);
            }
        });
        let command = |home: &Path, controller, mixed, managed| {
            let config = serde_json::json!({
                "external-controller": format!("127.0.0.1:{controller}"),
                "ipv6": false,
                "mixed-port": mixed,
                "dns": {
                    "enable": true,
                    "ipv6": false,
                    "nameserver": [format!("tls://{trusted}")],
                    "nameserver-policy-exclusive": true,
                    "nameserver-policy": {
                        "untrusted.example": [format!("tls://{untrusted}")],
                        "mismatch.example": [format!("tls://{mismatch}")]
                    }
                },
                "proxies": [
                    {"name": "DEAD", "type": "http", "server": "127.0.0.1", "port": dead_port},
                    {"name": "HEALTHY", "type": "direct"}
                ],
                "proxy-groups": [{
                    "name": "TRUST", "type": "url-test", "proxies": ["DEAD", "HEALTHY"],
                    "url": format!("https://{trusted}/health"), "interval": 300, "lazy": true
                }],
                "rules": ["MATCH,TRUST"]
            });
            let mut command = Command::new("unshare");
            command
                .args(["--mount", "--propagation", "private", "--", "sh", "-ec"])
                .arg("mount --bind \"$1\" /etc/ssl/certs; shift; exec \"$@\"")
                .arg("meow-test-ca")
                .arg(&certs)
                .arg(env!("CARGO_BIN_EXE_meow"))
                .arg("-d")
                .arg(home)
                .arg("--config-string")
                .arg(BASE64_STANDARD.encode(config.to_string()))
                .env_remove("SSL_CERT_FILE")
                .env_remove("SSL_CERT_DIR")
                .env("MEOW_RUNTIME_DIR", home.join("runtime"));
            if managed {
                command.arg("--managed-desktop");
            }
            command
        };
        let probe = async |controller, address| {
            api(
                controller,
                "GET",
                &format!("/proxies/HEALTHY/delay?url=https://{address}/health&timeout=2000"),
                "",
            )
            .await
        };
        let query = async |controller, host: &str| {
            api(
                controller,
                "GET",
                &format!("/dns/query?name={host}&type=TXT"),
                "",
            )
            .await
        };
        let controller = loopback::tcp_port();
        let mixed = loopback::tcp_port();
        let home = tempfile::tempdir().unwrap();
        let mut meow = loopback::spawn_command(
            command(home.path(), controller, mixed, true),
            home.path(),
            controller,
        )
        .await;
        let ((https_status, https), (dns_status, dns)) = tokio::join!(
            probe(controller, trusted),
            query(controller, "trusted.example")
        );
        eprintln!("registered CA HTTPS {https_status}, DNS over TLS {dns_status}");
        assert_eq!(https_status, 200, "trusted HTTPS probe: {https}");
        assert_eq!(dns_status, 200, "trusted DNS over TLS: {dns}");
        assert!(
            dns["Answer"][0]["data"]
                .as_str()
                .unwrap_or("")
                .contains("C10"),
            "{dns}"
        );
        for (address, host, connections) in [
            (untrusted, "untrusted.example", untrusted_connections),
            (mismatch, "mismatch.example", mismatch_connections),
        ] {
            let before = connections.load(Ordering::Relaxed);
            let ((https_status, https), (dns_status, dns)) =
                tokio::join!(probe(controller, address), query(controller, host));
            eprintln!("{host} HTTPS {https_status}, DNS over TLS {dns_status}");
            assert_eq!(
                https_status, 503,
                "invalid HTTPS chain at {address}: {https}"
            );
            assert_eq!(
                dns_status, 500,
                "invalid DNS over TLS chain for {host}: {dns}"
            );
            assert!(
                connections.load(Ordering::Relaxed) >= before + 2,
                "HTTPS and DNS must both reach the TLS fixture for {host}"
            );
        }
        let (status, delays) = api(
            controller,
            "GET",
            &format!("/group/TRUST/delay?url=https://{trusted}/health&timeout=2000"),
            "",
        )
        .await;
        assert_eq!(status, 200, "{delays}");
        assert!(
            delays.get("HEALTHY").is_some() && delays.get("DEAD").is_none(),
            "{delays}"
        );
        let (status, group) = api(controller, "GET", "/proxies/TRUST", "").await;
        assert_eq!(status, 200, "{group}");
        assert_eq!(group["now"], "DEAD", "{group}");
        let (origin, _, _, _) = loopback::echo_origins().await;
        let (mut stream, reply) = loopback::socks_request(mixed, 1, origin).await;
        assert_eq!(reply[1], 0, "{reply:?}");
        assert_eq!(&echo(&mut stream, b"system-ca").await, b"system-ca");
        let (status, group) = api(controller, "GET", "/proxies/TRUST", "").await;
        assert_eq!(status, 200, "{group}");
        assert_eq!(group["now"], "HEALTHY", "{group}");
        eprintln!("URL-test selected {}", group["now"]);
        meow.kill().await.unwrap();

        let controller = loopback::tcp_port();
        let home = tempfile::tempdir().unwrap();
        let mut ordinary = loopback::spawn_command(
            command(home.path(), controller, 0, false),
            home.path(),
            controller,
        )
        .await;
        let ((https_status, https), (dns_status, dns)) = tokio::join!(
            probe(controller, trusted),
            query(controller, "ordinary.example")
        );
        eprintln!("ordinary mode HTTPS {https_status}, DNS over TLS {dns_status}");
        assert_eq!(https_status, 503, "{https}");
        assert_eq!(dns_status, 500, "{dns}");
        ordinary.kill().await.unwrap();
    })
    .await
    .expect("Linux system CA verification timed out");
}
