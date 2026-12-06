#![cfg(feature = "listener-mixed")]

#[allow(dead_code)]
#[path = "support/outbound_loopback.rs"]
mod loopback;

use base64::prelude::*;
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

async fn api(port: u16, method: &str, path: &str, body: &str) -> (u16, Value) {
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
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

async fn put(port: u16, yaml: &str, force: bool) -> (u16, Value) {
    let body = serde_json::json!({"payload": BASE64_STANDARD.encode(yaml)}).to_string();
    let path = if force {
        "/configs?force=true"
    } else {
        "/configs"
    };
    api(port, "PUT", path, &body).await
}

async fn echo(conn: &mut TcpStream, data: &[u8]) {
    conn.write_all(data).await.unwrap();
    let mut actual = vec![0; data.len()];
    conn.read_exact(&mut actual)
        .await
        .unwrap_or_else(|err| panic!("echo {:?} failed: {err}", String::from_utf8_lossy(data)));
    assert_eq!(actual, data);
}

async fn connect(port: u16, target: SocketAddr) -> TcpStream {
    let (conn, reply) = loopback::socks_request(port, 1, target).await;
    assert_eq!(reply[1], 0, "SOCKS CONNECT response: {reply:?}");
    conn
}

async fn assert_closed(conn: &mut TcpStream) {
    assert!(matches!(conn.read(&mut [0]).await, Ok(0) | Err(_)));
}

fn listener_port(listeners: &Value, name: &str) -> u16 {
    listeners
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
        .and_then(|entry| entry["port"].as_u64())
        .unwrap_or_else(|| panic!("listener {name} not found in {listeners}"))
        .try_into()
        .unwrap()
}

#[tokio::test]
async fn hot_reload_listener_preserves_existing_stream() {
    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let old_port = loopback::tcp_port();
        let new_port = loopback::tcp_port();
        let (target, _, origin_dials, _) = loopback::echo_origins().await;
        let config = |port, policy| {
            format!(
                "external-controller: 127.0.0.1:{controller}\nmixed-port: {port}\n\
                 listeners: [{{name: ephemeral, type: socks5, listen: 127.0.0.1, port: 0}}]\n\
                 rules: ['MATCH,{policy}']\n"
            )
        };
        let mut meow = loopback::spawn(
            Path::new(env!("CARGO_BIN_EXE_meow")),
            home.path(),
            &config(old_port, "DIRECT"),
            controller,
        )
        .await;
        let mut old = connect(old_port, target).await;
        echo(&mut old, b"original listener").await;
        let (_, before) = api(controller, "GET", "/listeners", "").await;
        let ephemeral = listener_port(&before, "ephemeral");
        assert_ne!(ephemeral, 0);

        let (status, reply) = put(controller, &config(new_port, "DIRECT"), false).await;
        assert_eq!(status, 204, "{reply}");
        echo(&mut old, b"accepted before the change").await;
        assert!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, old_port))
                .await
                .is_err(),
            "the old port accepted a new connection after the commit"
        );
        let mut new = connect(new_port, target).await;
        echo(&mut new, b"new listener").await;
        let (_, after) = api(controller, "GET", "/listeners", "").await;
        assert_eq!(listener_port(&after, "ephemeral"), ephemeral);
        assert!(after
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["port"] == new_port));
        assert!(!after
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["port"] == old_port));

        // The first newly bound listener must be released if a later one fails.
        let vacant = loopback::tcp_port();
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let busy = held.local_addr().unwrap().port();
        let candidate = config(vacant, "DIRECT").replace(
            "listeners: [",
            &format!("listeners: [{{name: occupied, type: http, port: {busy}}}, "),
        );
        let (status, rejected) = put(controller, &candidate, true).await;
        assert_eq!(status, 409, "{rejected}");
        assert!(rejected["message"]
            .as_str()
            .unwrap()
            .contains(&busy.to_string()));
        let (_, still_live) = api(controller, "GET", "/listeners", "").await;
        assert_eq!(still_live, after);
        let (_, still_committed) = api(controller, "GET", "/configs", "").await;
        assert_eq!(still_committed["mixed-port"], new_port);
        let freed = TcpListener::bind((Ipv4Addr::LOCALHOST, vacant))
            .await
            .unwrap();
        drop(freed);
        echo(&mut old, b"draining after rollback").await;
        echo(&mut new, b"new stream after rollback").await;
        echo(
            &mut connect(new_port, target).await,
            b"accepted after rollback",
        )
        .await;

        // Replacing a specific bind with a wildcard on that same port would
        // require releasing the old socket before the candidate can be proven.
        let mut overlap = config(new_port, "DIRECT");
        overlap.push_str("allow-lan: true\nbind-address: '*'\n");
        let (status, rejected) = put(controller, &overlap, false).await;
        assert_eq!(status, 409, "{rejected}");
        assert!(rejected["message"].as_str().unwrap().contains("restart"));
        echo(&mut new, b"unchanged after overlapping bind").await;

        let mut guarded = config(new_port, "DIRECT");
        guarded.push_str("lan-allowed-ips: []\n");
        let (status, rejected) = put(controller, &guarded, true).await;
        assert_eq!(status, 409, "{rejected}");
        assert!(rejected["message"].as_str().unwrap().contains("LAN ACL"));
        echo(
            &mut connect(new_port, target).await,
            b"old ACL still allows loopback",
        )
        .await;

        // The same socket can be kept while the handler settings change.
        let mut previous_handler = connect(ephemeral, target).await;
        echo(&mut previous_handler, b"original handler").await;
        let edited =
            config(new_port, "DIRECT").replace("name: ephemeral", "name: ephemeral, proxy: REJECT");
        let (status, reply) = put(controller, &edited, false).await;
        assert_eq!(status, 204, "{reply}");
        let (_, listeners) = api(controller, "GET", "/listeners", "").await;
        assert_eq!(listener_port(&listeners, "ephemeral"), ephemeral);
        let before_reject = origin_dials.load(Ordering::Relaxed);
        assert_closed(&mut connect(ephemeral, target).await).await;
        assert_eq!(origin_dials.load(Ordering::Relaxed), before_reject);
        echo(&mut previous_handler, b"accepted by the original handler").await;

        let cold_port = loopback::tcp_port();
        let (status, reply) = put(controller, &config(cold_port, "REJECT"), false).await;
        assert_eq!(status, 204, "{reply}");
        assert_closed(&mut old).await;
        assert_closed(&mut new).await;
        assert_closed(&mut previous_handler).await;
        assert_closed(&mut connect(cold_port, target).await).await;
        assert_eq!(origin_dials.load(Ordering::Relaxed), before_reject);
        meow.kill().await.unwrap();
    })
    .await
    .expect("listener update, rollback and full reload must finish promptly");
}

#[tokio::test]
async fn route_reload_keeps_startup_bind_failure_local_to_that_listener() {
    timeout(loopback::DEADLINE, async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let working = loopback::tcp_port();
        let blocked = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let busy = blocked.local_addr().unwrap().port();
        let (target, _, _, _) = loopback::echo_origins().await;
        let config = |policy| {
            format!(
                "external-controller: 127.0.0.1:{controller}\nmixed-port: {working}\n\
                 socks-port: {busy}\nrules: ['MATCH,{policy}']\n"
            )
        };
        let mut meow = loopback::spawn(
            Path::new(env!("CARGO_BIN_EXE_meow")),
            home.path(),
            &config("DIRECT"),
            controller,
        )
        .await;
        let mut old = connect(working, target).await;
        echo(&mut old, b"working at startup").await;

        let (status, reply) = put(controller, &config("REJECT"), false).await;
        assert_eq!(status, 204, "{reply}");
        assert_closed(&mut old).await;
        assert_closed(&mut connect(working, target).await).await;
        let (_, live) = api(controller, "GET", "/listeners", "").await;
        assert_eq!(live.as_array().unwrap().len(), 1);
        assert_eq!(listener_port(&live, "mixed"), working);
        meow.kill().await.unwrap();
    })
    .await
    .expect("an unchanged skipped inbound must not hold up a route reload");
}
