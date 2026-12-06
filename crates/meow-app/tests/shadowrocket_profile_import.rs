#![cfg(all(
    feature = "ss",
    feature = "trojan",
    feature = "vmess",
    feature = "vless",
    feature = "hysteria2",
    feature = "listener-mixed",
    feature = "listener-shadowsocks"
))]

#[allow(dead_code)]
#[path = "support/outbound_loopback.rs"]
mod loopback;

use base64::prelude::*;
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Output;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::timeout;

const MEOW: &str = env!("CARGO_BIN_EXE_meow");

async fn run(home: &Path, args: &[&str]) -> Output {
    timeout(
        loopback::DEADLINE,
        Command::new(MEOW)
            .arg("-d")
            .arg(home)
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("local import and validation must finish")
    .unwrap()
}

async fn import(home: &Path, content: &str, format: &str) -> Output {
    let source = home.join("source.conf");
    std::fs::write(&source, content).unwrap();
    run(
        home,
        &[
            "import-shadowrocket",
            source.to_str().unwrap(),
            "--format",
            format,
        ],
    )
    .await
}

fn preview(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "expected a JSON preview: {err}; {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

async fn api(port: u16, method: &str, path: &str, payload: &str) -> (u16, Value) {
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let data = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    socket.write_all(data.as_bytes()).await.unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).await.unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (
        status,
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(body).unwrap()
        },
    )
}

#[tokio::test]
async fn import_profile_preserves_order_and_supported_settings() {
    let home = tempfile::tempdir().unwrap();
    let output = import(home.path(), concat!(
        "\u{feff}# local fixture\r\n",
        "[Proxy]\r\n",
        "Edge = ss, 127.0.0.1, 16001, method=aes-128-gcm, password=\"comma,here\", udp-relay=true\r\n",
        "TLS = trojan, 127.0.0.1, 16002, password=fixture, peer=tls.example\r\n",
        "VM = vmess, 127.0.0.1, 16003, password=3ba8aaf5-8019-4eaf-a0f5-d9cad5e45868, alterId=0, method=auto\r\n",
        "VL = vless, 127.0.0.1, 16004, uuid=b42679a5-36c0-4c03-ba66-f9a5f97331b1, tls=true, obfs=websocket, obfs-uri=/bridge, obfs-host=ws.example\r\n",
        "Hy = hysteria2, 127.0.0.1, 16005, auth=fixture, peer=hy.example\r\n",
        "[Proxy Group]\r\n",
        "Pick = select, Edge, TLS, VM, VL, Hy\r\n",
        "Fast = url-test, Edge, VL, url=http://127.0.0.1:9/health, interval=600, tolerance=40\r\n",
        "Backup = fallback, TLS, Hy, url=http://127.0.0.1:9/health, interval=900\r\n",
        "[Rule]\r\n",
        "DOMAIN,one.example,Pick\r\n",
        "DOMAIN-SUFFIX,example,Fast\r\n",
        "DOMAIN-KEYWORD,sample,Backup\r\n",
        "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve\r\n",
        "IP-CIDR6,2001:db8::/32,DIRECT,no-resolve\r\n",
        "GEOIP,CN,Pick\r\n",
        "FINAL,DIRECT\r\n",
        "[Host]\r\n",
        "one.example = 192.0.2.1\r\n",
        "v6.example = 2001:db8::1\r\n",
    ), "json").await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = preview(&output);
    assert_eq!(report["canApply"], true, "{report}");
    let yaml = report["yaml"].as_str().unwrap();
    let raw = meow_config::parse_raw_yaml(yaml).unwrap();
    assert_eq!(
        raw.rules.unwrap(),
        [
            "DOMAIN,one.example,Pick",
            "DOMAIN-SUFFIX,example,Fast",
            "DOMAIN-KEYWORD,sample,Backup",
            "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
            "IP-CIDR6,2001:db8::/32,DIRECT,no-resolve",
            "GEOIP,CN,Pick",
            "MATCH,DIRECT"
        ]
    );
    let proxies = raw.proxies.unwrap();
    assert_eq!(
        proxies
            .iter()
            .map(|p| p["type"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["ss", "trojan", "vmess", "vless", "hysteria2"]
    );
    assert_eq!(proxies[0]["password"], "comma,here");
    assert_eq!(proxies[1]["sni"], "tls.example");
    assert_eq!(proxies[3]["ws-opts"]["path"], "/bridge");
    assert_eq!(proxies[3]["ws-opts"]["headers"]["Host"], "ws.example");
    let groups = raw.proxy_groups.unwrap();
    assert_eq!(
        groups
            .iter()
            .map(|g| g.group_type.as_str())
            .collect::<Vec<_>>(),
        ["select", "url-test", "fallback"]
    );
    assert_eq!(
        groups[0].proxies.as_deref().unwrap(),
        ["Edge", "TLS", "VM", "VL", "Hy"]
    );
    assert_eq!(raw.hosts.unwrap().len(), 2);
    let path = home.path().join("preview.yaml");
    std::fs::write(&path, yaml).unwrap();
    let validation = run(home.path(), &["-t", "-f", path.to_str().unwrap()]).await;
    assert!(validation.status.success(), "{validation:?}");
}

#[tokio::test]
async fn import_reports_blocking_fields_at_source_positions() {
    let home = tempfile::tempdir().unwrap();
    let content = concat!(
        "[Proxy]\n",
        "Edge = ss, 127.0.0.1, 99999, password=not-for-diagnostics, method=aes-128-gcm\n",
        "[Proxy Group]\n",
        "Pick = select, Missing\n",
        "[Rule]\n",
        " DOMAIN-SUFFIX,example.com,Pick\n",
        "FINAL,DIRECT\n",
        "[Host]\n",
        "one.example = server:127.0.0.1\n",
        "[Script]\n",
        "test = analysis-only\n",
        "[Proxy]\n",
        "Quoted = ss, 127.0.0.1, 16001, method=aes-128-gcm, password=\"fixture\"suffix\n",
        "\"Spaced \" = ss, 127.0.0.1, 16001, method=aes-128-gcm, password=fixture\n",
        "[General]\n",
        "ipv6 = true, false\n",
        "[Host]\n",
        "another.example = 192.0.2.1\n",
        "Another.Example. = 192.0.2.2\n",
    );
    let output = import(home.path(), content, "json").await;
    assert!(!output.status.success());
    let report = preview(&output);
    assert_eq!(report["canApply"], false);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    let missing: Vec<_> = [2, 4, 9, 11, 13, 14, 16, 19]
        .into_iter()
        .filter(|expected| {
            !diagnostics
                .iter()
                .any(|d| d["line"] == *expected && d["column"].as_u64().unwrap_or(0) > 0)
        })
        .collect();
    assert!(
        missing.is_empty(),
        "missing diagnostics at lines {missing:?}: {diagnostics:?}"
    );
    assert!(!diagnostics
        .iter()
        .any(|d| d.to_string().contains("not-for-diagnostics")));
    let yaml_output = import(home.path(), content, "yaml").await;
    assert!(!yaml_output.status.success());
    assert!(
        yaml_output.stdout.is_empty(),
        "a blocked preview must emit no installable YAML"
    );
}

#[tokio::test]
async fn import_preview_leaves_running_config_untouched_until_applied() {
    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let peer_home = tempfile::tempdir().unwrap();
        let admin = loopback::tcp_port();
        let mixed = loopback::tcp_port();
        let ss_port = loopback::udp_port();
        let (origin, _, origin_dials, _) = loopback::echo_origins().await;
        let peer_yaml = format!(
            "listeners: [{{name: local-ss, type: shadowsocks, listen: 127.0.0.1, port: {ss_port}, cipher: aes-128-gcm, password: fixture, udp: true}}]\n\
             rules: ['MATCH,DIRECT']\n"
        );
        let _peer = loopback::spawn(Path::new(MEOW), peer_home.path(), &peer_yaml, ss_port).await;
        let runtime = format!(
            "external-controller: 127.0.0.1:{admin}\nmixed-port: {mixed}\n\
             dns: {{enable: true, use-hosts: true, nameserver: ['rcode://name_error']}}\n"
        );
        let old = format!("{runtime}rules: ['MATCH,REJECT']\n");
        let _meow = loopback::spawn(Path::new(MEOW), home.path(), &old, admin).await;

        let source = format!(
            "[Proxy]\nEdge = ss, 127.0.0.1, {ss_port}, method=aes-128-gcm, password=fixture\n\
             [Proxy Group]\nPick = select, Edge\n[Rule]\nDOMAIN,local.example,DIRECT\nIP-CIDR,127.0.0.1/32,Pick,no-resolve\nFINAL,REJECT\n\
             [Host]\nlocal.example = 127.0.0.1\n"
        );
        for candidate in [source.replace("Pick = select, Edge", "Pick = select, Unknown"), source.clone()] {
            let output = import(home.path(), &candidate, "json").await;
            let report = preview(&output);
            assert_eq!(report["canApply"], output.status.success());
            // A rejected import or a preview the caller decides to skip is read-only.
            assert_eq!(std::fs::read_to_string(home.path().join("config.yaml")).unwrap(), old);
            let (mut stream, _) = loopback::socks_request(mixed, 1, origin).await;
            assert!(matches!(stream.read(&mut [0]).await, Ok(0) | Err(_)));
            assert_eq!(origin_dials.load(std::sync::atomic::Ordering::Relaxed), 0);
        }

        let output = import(home.path(), &source, "yaml").await;
        assert!(output.status.success(), "{output:?}");
        let converted = String::from_utf8(output.stdout).unwrap();
        let payload = BASE64_STANDARD.encode(format!("{runtime}{converted}"));
        let (status, body) = api(admin, "PUT", "/configs", &json!({"payload": payload}).to_string()).await;
        assert_eq!(status, 204, "{body}");
        let (mut stream, reply) = loopback::socks_request(mixed, 1, origin).await;
        assert_eq!(reply[1], 0);
        stream.write_all(b"converted profile").await.unwrap();
        let mut echo = [0; 17];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"converted profile");
        let (_, connections) = api(admin, "GET", "/connections", "").await;
        assert!(connections["connections"].as_array().unwrap().iter().any(|entry| {
            entry["chains"].as_array().is_some_and(|chain| chain.contains(&json!("Edge")))
        }), "{connections}");

        let mut host_stream = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed)).await.unwrap();
        host_stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut auth = [0; 2];
        host_stream.read_exact(&mut auth).await.unwrap();
        assert_eq!(auth, [5, 0]);
        let host = b"local.example";
        let mut request = vec![5, 1, 0, 3, host.len() as u8];
        request.extend_from_slice(host);
        request.extend_from_slice(&origin.port().to_be_bytes());
        host_stream.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        host_stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[..4], [5, 0, 0, 1]);
        host_stream.write_all(b"imported hosts").await.unwrap();
        let mut echo = [0; 14];
        host_stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"imported hosts");
    })
    .await
    .expect("local import, preview and application must finish promptly");
}
