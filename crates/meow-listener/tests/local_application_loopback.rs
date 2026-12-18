//! End-to-end integration test: loopback HTTP, HTTP CONNECT, and SOCKS5
//! connections through a real `MixedListener` with `tun.enable: false` and
//! `find-process-mode: off` attribute the current test process and route via
//! `local-application-rules`, falling back cleanly when no app rule matches.
#![cfg(all(
    feature = "listener-mixed",
    not(target_env = "ohos"),
    any(
        target_os = "windows",
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    )
))]

use meow_common::{DnsMode, TunnelMode};
use meow_dns::Resolver;
use meow_listener::MixedListener;
use meow_trie::DomainTrie;
use meow_tunnel::{ProcessLookupMode, Tunnel};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

fn escape_rule_regex(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len() * 2 + 12);
    out.push_str(r"(?-i:\A");
    for ch in literal.chars() {
        match ch {
            ',' => out.push_str(r"\x{2c}"),
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
            | '-' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push_str(r"\z)");
    out
}

fn current_exe_rule_regex() -> String {
    let exe = std::env::current_exe().expect("current_exe must resolve in tests");
    #[cfg(unix)]
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    escape_rule_regex(&exe.to_string_lossy())
}

async fn spawn_counting_tunnel_proxy() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut len = 0;
                while !buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf[len..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => len += n,
                    }
                }
                if stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }

                let n = match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                if buf[..n].starts_with(b"GET ") {
                    let mut acc = buf[..n].to_vec();
                    while !acc.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(m) => acc.extend_from_slice(&buf[..m]),
                        }
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    return;
                }

                if stream.write_all(&buf[..n]).await.is_err() {
                    return;
                }
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(m) => {
                            if stream.write_all(&buf[..m]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, hits)
}

async fn start_mixed_on(
    tcp_listener: TcpListener,
    target_addr: SocketAddr,
    fallback_addr: SocketAddr,
    app_regex: &str,
    exe_leak_guard_regex: &str,
) -> (SocketAddr, Tunnel, JoinHandle<()>) {
    let yaml = format!(
        r#"
mode: rule
find-process-mode: off
tun:
  enable: false
proxies:
  - name: TARGET
    type: http
    server: 127.0.0.1
    port: {target_port}
  - name: FALLBACK
    type: http
    server: 127.0.0.1
    port: {fallback_port}
local-application-rules:
  - 'AND,((OR,((IN-TYPE,TUN),(IN-TYPE,HTTP),(IN-TYPE,SOCKS5))),(PROCESS-PATH-REGEX,{app_regex})),TARGET'
rules:
  - 'PROCESS-PATH-REGEX,{exe_leak_guard_regex},REJECT'
  - MATCH,FALLBACK
"#,
        target_port = target_addr.port(),
        fallback_port = fallback_addr.port(),
    );
    let tunnel = Tunnel::new(Arc::new(Resolver::new(
        vec![],
        vec![],
        DnsMode::Normal,
        DomainTrie::new(),
        false,
        true,
    )));
    let config = meow_config::load_config_from_str(&yaml).await.unwrap();
    tunnel.set_mode(TunnelMode::Rule);
    tunnel.set_process_lookup_mode(ProcessLookupMode::Off);
    tunnel.update_routing_with_local_applications(
        config.proxies,
        config.rules,
        config.sub_rules,
        config.dialer_registry,
        config.local_application_rules,
    );

    let bound = tcp_listener.local_addr().unwrap();
    let mixed = MixedListener::new(tunnel.clone(), bound, "mixed-loopback-test".to_string());
    let task = tokio::spawn(async move {
        let _ = mixed.run_on(tcp_listener).await;
    });
    (bound, tunnel, task)
}

async fn send_plain_http(proxy_addr: SocketAddr) {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client
        .write_all(
            b"GET http://app-loopback.test/hello HTTP/1.1\r\nHost: app-loopback.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "unexpected HTTP reply: {text}"
    );
    assert!(text.ends_with("ok"), "unexpected HTTP body: {text}");
}

async fn send_http_connect(proxy_addr: SocketAddr, check_tunnel: Option<&Tunnel>) {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client
        .write_all(b"CONNECT app-loopback.test:443 HTTP/1.1\r\nHost: app-loopback.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
        assert!(head.len() < 4096);
    }
    let head_str = String::from_utf8_lossy(&head);
    assert!(
        head_str.contains("200"),
        "expected 200 CONNECT, got {head_str}"
    );

    let probe = b"connect-loopback-ok";
    client.write_all(probe).await.unwrap();
    let mut echoed = vec![0u8; probe.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed.as_slice(), probe);

    if let Some(tunnel) = check_tunnel {
        assert_active_loopback_metadata_is_private(tunnel, meow_common::ConnType::Https, "TARGET");
    }
}

fn assert_active_loopback_metadata_is_private(
    tunnel: &Tunnel,
    expected_conn_type: meow_common::ConnType,
    expected_chain: &str,
) {
    let conns = tunnel.inner().stats.active_connections();
    let conn = conns
        .iter()
        .find(|c| c.metadata.conn_type == expected_conn_type)
        .unwrap_or_else(|| {
            panic!(
                "expected active {expected_conn_type:?} connection (found {})",
                conns.len()
            )
        });
    assert_eq!(conn.rule, "AND");
    assert!(conn.rule_payload.is_empty());
    assert!(conn.chains.iter().any(|c| c.as_ref() == expected_chain));
    assert!(
        conn.metadata.process.is_empty()
            && conn.metadata.process_path.is_empty()
            && conn.metadata.uid.is_none(),
        "find-process-mode: off must keep process fields empty in /connections"
    );
}

async fn send_socks5_connect(proxy_addr: SocketAddr, check_tunnel: Option<&Tunnel>) {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let host = b"app-loopback.test";
    let mut req = vec![0x05, 0x01, 0x00];
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
    req.extend_from_slice(host);
    req.extend_from_slice(&443u16.to_be_bytes());
    client.write_all(&req).await.unwrap();

    let mut greet = [0u8; 2];
    client.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [0x05, 0x00]);

    let mut reply_head = [0u8; 4];
    client.read_exact(&mut reply_head).await.unwrap();
    assert_eq!(
        reply_head[0..2],
        [0x05, 0x00],
        "SOCKS5 reply failed: {reply_head:?}"
    );
    let addr_len = match reply_head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            client.read_exact(&mut l).await.unwrap();
            l[0] as usize
        }
        other => panic!("unexpected ATYP {other}"),
    };
    let mut skip = vec![0u8; addr_len + 2];
    client.read_exact(&mut skip).await.unwrap();

    let probe = b"socks5-loopback-ok";
    client.write_all(probe).await.unwrap();
    let mut echoed = vec![0u8; probe.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed.as_slice(), probe);

    if let Some(tunnel) = check_tunnel {
        assert_active_loopback_metadata_is_private(tunnel, meow_common::ConnType::Socks5, "TARGET");
    }
}

#[tokio::test]
async fn loopback_http_connect_and_socks5_hit_local_application_rules_and_fallback() {
    meow_common::process_lookup::disable_socket_table_cache();

    let (target_addr, target_hits) = spawn_counting_tunnel_proxy().await;
    let (fallback_addr, fallback_hits) = spawn_counting_tunnel_proxy().await;
    let exe_regex = current_exe_rule_regex();

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (proxy_addr, tunnel, task) = start_mixed_on(
        tcp_listener,
        target_addr,
        fallback_addr,
        &exe_regex,
        &exe_regex,
    )
    .await;

    send_plain_http(proxy_addr).await;
    send_http_connect(proxy_addr, Some(&tunnel)).await;
    send_socks5_connect(proxy_addr, Some(&tunnel)).await;

    assert_eq!(target_hits.load(Ordering::SeqCst), 3);
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);

    // Non-matching app regex falls back to FALLBACK without leaking owner
    // identity into ordinary `PROCESS-PATH-REGEX` rules under `find-process-mode: off`.
    let miss_cfg = meow_config::load_config_from_str(
        "local-application-rules:\n  - 'AND,((OR,((IN-TYPE,TUN),(IN-TYPE,HTTP),(IN-TYPE,SOCKS5))),(PROCESS-PATH-REGEX,(?-i:\\A/nonexistent/other\\z))),TARGET'\n",
    )
    .await
    .unwrap();
    tunnel.update_local_application_rules(miss_cfg.local_application_rules);

    send_plain_http(proxy_addr).await;
    send_http_connect(proxy_addr, None).await;
    send_socks5_connect(proxy_addr, None).await;

    assert_eq!(target_hits.load(Ordering::SeqCst), 3);
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 3);

    task.abort();
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn dual_stack_loopback_listener_canonicalizes_v4_mapped_v6_endpoints() {
    meow_common::process_lookup::disable_socket_table_cache();

    let (target_addr, target_hits) = spawn_counting_tunnel_proxy().await;
    let (fallback_addr, fallback_hits) = spawn_counting_tunnel_proxy().await;
    let exe_regex = current_exe_rule_regex();

    let Ok(tcp_listener) = TcpListener::bind("[::]:0").await else {
        return;
    };

    let (bound, tunnel, task) = start_mixed_on(
        tcp_listener,
        target_addr,
        fallback_addr,
        &exe_regex,
        &exe_regex,
    )
    .await;
    let v4_proxy: SocketAddr = format!("127.0.0.1:{}", bound.port()).parse().unwrap();

    send_plain_http(v4_proxy).await;
    send_http_connect(v4_proxy, Some(&tunnel)).await;
    send_socks5_connect(v4_proxy, Some(&tunnel)).await;

    assert_eq!(target_hits.load(Ordering::SeqCst), 3);
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);

    task.abort();
}
