#![cfg(feature = "dns-server")]

#[allow(dead_code)]
#[path = "support/outbound_loopback.rs"]
mod loopback;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use meow_dns::DnsClient;
use meow_rules::mrs_parser::{write_geosite_mrs, GeositePayload};
use meow_transport::Transport;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::time::timeout;

const REAL_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 15);
const REAL_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 15);

async fn dns_origin() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut packet = [0; 512];
        while let Ok((size, peer)) = socket.recv_from(&mut packet).await {
            let question = &packet[12..size];
            let name_end = question.iter().position(|byte| *byte == 0).unwrap() + 1;
            let question_type = [question[name_end], question[name_end + 1]];
            let bytes = match question_type {
                [0, 1] => REAL_V4.octets().to_vec(),
                [0, 28] => REAL_V6.octets().to_vec(),
                _ => panic!("unexpected fixture query type {question_type:?}"),
            };
            let mut response = packet[..2].to_vec();
            response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            response.extend_from_slice(&question[..name_end + 4]);
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&question_type);
            response.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, bytes.len().try_into().unwrap()]);
            response.extend_from_slice(&bytes);
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    address
}

async fn controller_request(
    controller: u16,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, String) {
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, controller))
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
    let (header, body) = response.split_once("\r\n\r\n").unwrap();
    (
        header.split_whitespace().nth(1).unwrap().parse().unwrap(),
        body.into(),
    )
}

async fn replace_config(controller: u16, config: &Value) -> (u16, String) {
    let body = json!({ "payload": config.to_string() }).to_string();
    controller_request(controller, "PUT", "/configs", &body).await
}

async fn addresses(client: &DnsClient, name: &str) -> Vec<IpAddr> {
    client
        .lookup_ip(name)
        .await
        .unwrap_or_else(|error| panic!("{name} failed: {error}"))
        .0
}

fn assert_fake(answers: &[IpAddr]) {
    let [IpAddr::V4(ipv4), IpAddr::V6(ipv6)] = answers else {
        panic!("expected a fake pair, got {answers:?}");
    };
    assert_eq!(ipv4.octets()[..2], [198, 18], "{answers:?}");
    assert_eq!(ipv6.segments()[..4], [0xfd00, 0x19, 0, 0], "{answers:?}");
}

#[tokio::test]
async fn fake_ip_rules_choose_real_or_fake_in_order_for_both_families() {
    timeout(Duration::from_secs(20), async {
        let home = tempfile::tempdir().unwrap();
        let upstream = dns_origin().await;
        let controller = loopback::tcp_port();
        let listen = SocketAddr::from((Ipv4Addr::LOCALHOST, loopback::udp_port()));
        let geosite = home.path().join("geosite.mrs");
        std::fs::write(
            &geosite,
            write_geosite_mrs(&GeositePayload {
                categories: vec![("f4-test".into(), vec!["geosite.example.test".into()])],
            })
            .unwrap(),
        )
        .unwrap();
        let config = |mode: &str, filters: &[&str]| {
            json!({
                "external-controller": format!("127.0.0.1:{controller}"),
                "ipv6": true,
                "geodata": { "geosite-path": geosite },
                "dns": {
                    "enable": true,
                    "ipv6": true,
                    "listen": listen.to_string(),
                    "enhanced-mode": "fake-ip",
                    "fake-ip-range": "198.18.0.1/16",
                    "fake-ip-range6": "fd00:19::1/64",
                    "fake-ip-filter-mode": mode,
                    "fake-ip-filter": filters,
                    "default-nameserver": [upstream.to_string()],
                    "nameserver": [upstream.to_string()],
                },
                "rule-providers": {
                    "LAN": {
                        "type": "inline",
                        "behavior": "domain",
                        "payload": ["provider.example.test"],
                    },
                    "NETWORKS": {
                        "type": "inline",
                        "behavior": "ipcidr",
                        "payload": ["192.0.2.0/24"],
                    },
                    "CLASSICAL": {
                        "type": "inline",
                        "behavior": "classical",
                        "payload": ["DOMAIN,classical.example.test", "IP-CIDR,192.0.2.0/24"],
                    },
                },
                "rules": ["MATCH,DIRECT"],
            })
        };
        let real_first = config(
            "rule",
            &[
                "DOMAIN,real.example.test,real-ip",
                "RULE-SET,LAN,REAL-IP",
                "RULE-SET,CLASSICAL,real-ip",
                "GEOSITE,f4-test,real-ip",
                r"DOMAIN-REGEX,^re{1,3}\.example\.test$,real-ip",
                "MATCH,fake-ip",
            ],
        );
        let path = home.path().join("config.yaml");
        std::fs::write(&path, real_first.to_string()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
        command
            .arg("-d")
            .arg(home.path())
            .arg("-f")
            .arg(&path)
            .env("MEOW_RUNTIME_DIR", home.path().join("runtime"));
        let mut core = loopback::spawn_command(command, home.path(), controller).await;
        let client = DnsClient::udp(listen).with_timeout(Duration::from_secs(2));
        let real = [IpAddr::from(REAL_V4), IpAddr::from(REAL_V6)];
        for name in [
            "real.example.test",
            "provider.example.test",
            "classical.example.test",
            "geosite.example.test",
            "ree.example.test",
        ] {
            assert_eq!(addresses(&client, name).await, real, "{name}");
        }
        assert_fake(&addresses(&client, "other.example.test").await);

        let mut updated = real_first.clone();
        updated["rule-providers"]["LAN"]["payload"] = json!(["new-provider.example.test"]);
        updated["dns"]["fake-ip-filter"]
            .as_array_mut()
            .unwrap()
            .pop();
        let (status, error) = replace_config(controller, &updated).await;
        assert_eq!(status, 204, "{error}");
        assert_eq!(addresses(&client, "new-provider.example.test").await, real);
        assert_fake(&addresses(&client, "provider.example.test").await);

        let fake_first = config(
            "rule",
            &["MATCH,fake-ip", "DOMAIN,real.example.test,real-ip"],
        );
        let (status, error) = replace_config(controller, &fake_first).await;
        assert_eq!(status, 204, "{error}");
        assert_fake(&addresses(&client, "real.example.test").await);

        for (mode, filter, problem) in [
            ("unknown", "real.example.test", "fake-ip-filter-mode"),
            ("rule", "MATCH,forward", "forward"),
            ("rule", "IP-CIDR,192.0.2.0/24,real-ip", "IP-CIDR"),
            ("rule", "RULE-SET,missing,real-ip", "missing"),
            ("rule", "RULE-SET,NETWORKS,real-ip", "NETWORKS"),
        ] {
            let (status, error) = replace_config(controller, &config(mode, &[filter])).await;
            assert_eq!(status, 400, "{mode} {filter}: {error}");
            assert!(error.contains(problem), "{error}");
            assert_fake(&addresses(&client, "real.example.test").await);
        }

        for (mode, real_name, fake_name) in [
            ("blacklist", "real.example.test", "other.example.test"),
            ("whitelist", "other.example.test", "real.example.test"),
        ] {
            let (status, error) =
                replace_config(controller, &config(mode, &["real.example.test"])).await;
            assert_eq!(status, 204, "{error}");
            assert_eq!(addresses(&client, real_name).await, real);
            assert_fake(&addresses(&client, fake_name).await);
        }
        core.kill().await.unwrap();
    })
    .await
    .expect("fake-IP rule verification timed out");
}

fn wire_name(name: &str) -> Vec<u8> {
    let mut output = Vec::new();
    for label in name.split('.') {
        output.push(label.len().try_into().unwrap());
        output.extend_from_slice(label.as_bytes());
    }
    output.push(0);
    output
}

fn wire_record(output: &mut Vec<u8>, name: &[u8], kind: u16, ttl: u32, data: &[u8]) {
    output.extend_from_slice(name);
    output.extend_from_slice(&kind.to_be_bytes());
    output.extend_from_slice(&[0, 1]);
    output.extend_from_slice(&ttl.to_be_bytes());
    let length: u16 = data.len().try_into().unwrap();
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(data);
}

async fn wire_dns_origin(ipv4: Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let received = Arc::clone(&queries);
    tokio::spawn(async move {
        let mut packet = [0; 512];
        while let Ok((size, peer)) = socket.recv_from(&mut packet).await {
            received.fetch_add(1, Ordering::Relaxed);
            let mut end = 12;
            let mut labels = Vec::new();
            while packet[end] != 0 {
                let label_end = end + 1 + usize::from(packet[end]);
                labels.push(std::str::from_utf8(&packet[end + 1..label_end]).unwrap());
                end = label_end;
            }
            let name = labels.join(".");
            let kind = u16::from_be_bytes(packet[end + 1..end + 3].try_into().unwrap());
            let question_end = end + 5;
            assert!(question_end <= size);
            if name == "timeout.example.test" {
                continue;
            }
            let rcode = match name.as_str() {
                "missing.example.test" => 3,
                "refused.example.test" => 5,
                _ => 0,
            };
            let nodata = name == "empty.example.test";
            let chain = name == "chain.example.test" && kind == 1;
            let count = if rcode != 0 || nodata {
                0
            } else if chain {
                2
            } else {
                1
            };
            let mut response = packet[..2].to_vec();
            response.extend_from_slice(&[0x81, 0xa0 | rcode]);
            response.extend_from_slice(&[0, 1, 0, count, 0, 1, 0, 1]);
            response.extend_from_slice(&packet[12..question_end]);

            let question_name = [0xc0, 0x0c];
            let terminal = wire_name("target.example.test");
            if chain {
                wire_record(&mut response, &question_name, 5, 37, &terminal);
                wire_record(&mut response, &terminal, 1, 43, &ipv4.octets());
            } else if count == 1 {
                let (ttl, data) = match kind {
                    1 => (37, ipv4.octets().to_vec()),
                    28 => (53, REAL_V6.octets().to_vec()),
                    16 => (19, b"\x04wire".to_vec()),
                    _ => panic!("unexpected query type {kind}"),
                };
                wire_record(&mut response, &question_name, kind, ttl, &data);
            }

            let mut soa = wire_name("ns.example.test");
            soa.extend(wire_name("hostmaster.example.test"));
            for number in [1_u32, 60, 60, 600, 37] {
                soa.extend(number.to_be_bytes());
            }
            wire_record(&mut response, &wire_name("example.test"), 6, 37, &soa);
            wire_record(
                &mut response,
                &wire_name("ns.example.test"),
                1,
                13,
                &[192, 0, 2, 200],
            );
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    (address, queries)
}

async fn query_controller(controller: u16, name: &str, kind: &str) -> (u16, Value) {
    let path = format!("/dns/query?name={name}&type={kind}");
    let (status, body) = controller_request(controller, "GET", &path, "").await;
    (status, serde_json::from_str(&body).unwrap())
}

async fn forward_through_node(mixed: u16, node: &TcpListener) -> String {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 12345));
    let (resolved, ()) = tokio::join!(
        async {
            let (mut socket, reply) = loopback::socks_request(mixed, 1, target).await;
            assert_eq!(reply[1], 0, "{reply:?}");
            socket.write_all(b"ping").await.unwrap();
            let mut resolved = String::new();
            socket.read_to_string(&mut resolved).await.unwrap();
            resolved
        },
        async {
            let (socket, _) = node.accept().await.unwrap();
            let resolved = socket.local_addr().unwrap().ip().to_string();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("CONNECT {target} HTTP/1.1\r\n"));
            while line != "\r\n" {
                line.clear();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
            }
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut probe = [0; 4];
            socket.read_exact(&mut probe).await.unwrap();
            assert_eq!(&probe, b"ping");
            socket.write_all(resolved.as_bytes()).await.unwrap();
            socket.shutdown().await.unwrap();
        }
    );
    resolved
}

#[tokio::test]
async fn node_dns_direct_tag_rejects_hostname_reentry_and_uses_literal() {
    timeout(Duration::from_secs(20), async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let mixed = loopback::tcp_port();
        let first_ip = Ipv4Addr::new(127, 0, 0, 42);
        let next_ip = Ipv4Addr::new(127, 0, 0, 43);
        let first_node = TcpListener::bind((first_ip, 0)).await.unwrap();
        let node_port = first_node.local_addr().unwrap().port();
        let next_node = TcpListener::bind((next_ip, node_port)).await.unwrap();
        let (first_dns, first_requests) = wire_dns_origin(first_ip).await;
        let (next_dns, next_requests) = wire_dns_origin(next_ip).await;
        let (fallback_dns, fallback_requests) = wire_dns_origin(REAL_V4).await;
        let config = |upstream: &str| {
            json!({
                "external-controller": format!("127.0.0.1:{controller}"),
                "mixed-port": mixed,
                "ipv6": false,
                "dns": {
                    "enable": true,
                    "use-system-hosts": false,
                    "nameserver": [fallback_dns.to_string()],
                    "proxy-server-nameserver": [fallback_dns.to_string()],
                    "proxy-server-nameserver-policy": {"node.example.test": upstream},
                    "nameserver-policy-exclusive": true,
                },
                "proxies": [
                    {"name": "NODE", "type": "direct"},
                    {"name": "UPSTREAM", "type": "http", "server": "node.example.test", "port": node_port},
                ],
                "rules": ["MATCH,UPSTREAM"],
            })
        };
        let invalid = config(&format!("udp://dns.example.test:{}#NODE", first_dns.port()));
        let path = home.path().join("config.yaml");
        let command = || {
            let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
            command
                .arg("-d")
                .arg(home.path())
                .arg("-f")
                .arg(&path)
                .arg("--managed-desktop")
                .env("MEOW_RUNTIME_DIR", home.path().join("runtime"))
                .kill_on_drop(true);
            command
        };
        std::fs::write(&path, invalid.to_string()).unwrap();
        let rejected = command().arg("-t").output().await.unwrap();
        assert!(!rejected.status.success(), "hostname upstream was accepted");
        let error = [rejected.stdout, rejected.stderr].concat();
        let error = String::from_utf8_lossy(&error);
        assert!(error.contains("literal") && error.contains("NODE"), "{error}");
        assert_eq!(first_requests.load(Ordering::Relaxed), 0);
        assert_eq!(fallback_requests.load(Ordering::Relaxed), 0);

        let valid = config(&format!("udp://{first_dns}#NODE"));
        std::fs::write(&path, valid.to_string()).unwrap();
        let accepted = command().arg("-t").output().await.unwrap();
        let logs = [accepted.stdout, accepted.stderr].concat();
        assert!(accepted.status.success(), "{}", String::from_utf8_lossy(&logs));
        let mut core = loopback::spawn_command(command(), home.path(), controller).await;
        assert_eq!(forward_through_node(mixed, &first_node).await, first_ip.to_string());
        assert_eq!(first_requests.load(Ordering::Relaxed), 1);

        let (status, error) = replace_config(controller, &invalid).await;
        assert_eq!(status, 400, "{error}");
        assert!(error.contains("literal") && error.contains("NODE"), "{error}");
        assert_eq!(forward_through_node(mixed, &first_node).await, first_ip.to_string());
        assert_eq!(first_requests.load(Ordering::Relaxed), 1);

        let replacement = config(&format!("udp://{next_dns}#NODE"));
        let (status, error) = replace_config(controller, &replacement).await;
        assert_eq!(status, 204, "{error}");
        assert_eq!(forward_through_node(mixed, &next_node).await, next_ip.to_string());
        assert_eq!(next_requests.load(Ordering::Relaxed), 1);

        let (status, error) = replace_config(controller, &valid).await;
        assert_eq!(status, 204, "{error}");
        assert_eq!(forward_through_node(mixed, &first_node).await, first_ip.to_string());
        assert_eq!(first_requests.load(Ordering::Relaxed), 2);
        assert_eq!(fallback_requests.load(Ordering::Relaxed), 0);
        core.kill().await.unwrap();
    })
    .await
    .expect("node DNS policy verification timed out");
}

#[tokio::test]
async fn dns_query_reports_wire_rcode_ttl_and_sections_for_address_records() {
    timeout(Duration::from_secs(40), async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let (upstream, received) = wire_dns_origin(REAL_V4).await;
        let fallback_ip = Ipv4Addr::new(203, 0, 113, 29);
        let (alternate, _) = wire_dns_origin(fallback_ip).await;
        let config = json!({
            "external-controller": format!("127.0.0.1:{controller}"),
            "ipv6": true,
            "hosts": {
                "local.example.test": "192.0.2.44",
                "v6-pin.example.test": "2001:db8::44",
            },
            "dns": {
                "enable": true,
                "default-nameserver": [upstream.to_string()],
                "nameserver": [upstream.to_string()],
                "nameserver-policy": {"policy.example.test": alternate.to_string()},
            },
            "rules": ["MATCH,DIRECT"],
        });
        let path = home.path().join("config.yaml");
        std::fs::write(&path, config.to_string()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
        command
            .arg("-d")
            .arg(home.path())
            .arg("-f")
            .arg(&path)
            .env("MEOW_RUNTIME_DIR", home.path().join("runtime"));
        let mut core = loopback::spawn_command(command, home.path(), controller).await;

        let (status, ok) = query_controller(controller, "chain.example.test", "A").await;
        assert_eq!(status, 200, "{ok}");
        assert_eq!(ok["Status"], 0, "{ok}");
        assert_eq!(ok["Question"][0]["Name"], "chain.example.test.");
        assert_eq!(ok["Answer"][0]["TTL"], 37, "{ok}");
        assert_eq!(ok["Answer"][0]["type"], 5, "{ok}");
        assert_eq!(ok["Answer"][1]["TTL"], 43, "{ok}");
        assert_eq!(ok["Answer"][1]["data"], REAL_V4.to_string());
        assert_eq!(ok["Authority"][0]["type"], 6);
        assert_eq!(ok["Additional"][0]["TTL"], 13);
        assert_eq!(ok["AD"], true);
        let (status, repeated) = query_controller(controller, "chain.example.test", "A").await;
        assert_eq!(status, 200, "{repeated}");
        assert_eq!(repeated["Answer"], ok["Answer"], "{repeated}");
        assert_eq!(repeated["Authority"], ok["Authority"], "{repeated}");

        for (name, kind, rcode) in [
            ("empty.example.test", "A", 0),
            ("missing.example.test", "A", 3),
            ("missing.example.test", "AAAA", 3),
        ] {
            let (status, negative) = query_controller(controller, name, kind).await;
            assert_eq!(status, 200, "{negative}");
            assert_eq!(negative["Status"], rcode, "{negative}");
            assert!(negative["Answer"].is_null(), "{negative}");
            assert_eq!(negative["Authority"][0]["type"], 6, "{negative}");
            assert_eq!(negative["Authority"][0]["TTL"], 37, "{negative}");
        }
        let (status, aaaa) = query_controller(controller, "ipv6.example.test", "AAAA").await;
        assert_eq!(status, 200, "{aaaa}");
        assert_eq!(aaaa["Answer"][0]["type"], 28);
        assert_eq!(aaaa["Answer"][0]["TTL"], 53);
        let (status, txt) = query_controller(controller, "text.example.test", "TXT").await;
        assert_eq!(status, 200, "{txt}");
        assert_eq!(txt["Answer"][0]["type"], 16);
        assert_eq!(txt["Answer"][0]["TTL"], 19);

        let (status, policy) = query_controller(controller, "policy.example.test", "A").await;
        assert_eq!(status, 200, "{policy}");
        assert_eq!(policy["Answer"][0]["data"], fallback_ip.to_string());
        let (status, hosts) = query_controller(controller, "local.example.test", "A").await;
        assert_eq!(status, 200, "{hosts}");
        assert_eq!(hosts["Answer"][0]["data"], "192.0.2.44");

        for name in ["refused.example.test", "timeout.example.test"] {
            let before = received.load(Ordering::Relaxed);
            let (status, failed) = query_controller(controller, name, "A").await;
            assert_eq!(status, 500, "{name}: {failed}");
            assert!(received.load(Ordering::Relaxed) > before);
        }

        let mut fallback = config.clone();
        fallback["dns"]["fallback"] = json!([alternate.to_string()]);
        fallback["dns"]["fallback-filter"] = json!({"geoip": false, "ipcidr": ["192.0.2.0/24"]});
        let (status, error) = replace_config(controller, &fallback).await;
        assert_eq!(status, 204, "{error}");
        let (status, answer) = query_controller(controller, "fallback.example.test", "A").await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["Answer"][0]["data"], fallback_ip.to_string());
        assert_eq!(answer["Answer"][0]["TTL"], 37);

        let mut fake = config;
        fake["ipv6"] = json!(false);
        fake["dns"]["enhanced-mode"] = json!("fake-ip");
        fake["dns"]["fake-ip-range"] = json!("198.18.0.1/16");
        let (status, error) = replace_config(controller, &fake).await;
        assert_eq!(status, 204, "{error}");
        let before = received.load(Ordering::Relaxed);
        let (status, fake_a) = query_controller(controller, "fake.example.test", "A").await;
        assert_eq!(status, 200, "{fake_a}");
        assert!(fake_a["Answer"][0]["data"]
            .as_str()
            .unwrap()
            .starts_with("198.18."));
        let (status, disabled) = query_controller(controller, "fake.example.test", "AAAA").await;
        assert_eq!(status, 200, "{disabled}");
        assert_eq!(disabled["Status"], 0);
        assert!(disabled["Answer"].is_null());
        assert_eq!(received.load(Ordering::Relaxed), before);
        let (status, pinned) = query_controller(controller, "v6-pin.example.test", "A").await;
        assert_eq!(status, 200, "{pinned}");
        assert_eq!(pinned["Answer"][0]["data"], REAL_V4.to_string());
        core.kill().await.unwrap();
    })
    .await
    .expect("address wire response verification timed out");
}

async fn tls_sniff_origin(ip: Ipv4Addr, tls: meow_transport::tls::server::TlsServer) -> SocketAddr {
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                let mut stream = tls.accept(Box::new(socket)).await.unwrap();
                let mut probe = [0; 4];
                stream.read_exact(&mut probe).await.unwrap();
                stream.write_all(&probe).await.unwrap();
                let _ = stream.read(&mut probe).await;
            });
        }
    });
    address
}

async fn sniffed_connection(
    controller: u16,
    mixed: u16,
    source: Ipv4Addr,
    destination: SocketAddr,
    tls: &meow_transport::tls::TlsLayer,
) -> String {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from((source, 0))).unwrap();
    let mut socket = socket
        .connect(SocketAddr::from((Ipv4Addr::LOCALHOST, mixed)))
        .await
        .unwrap();
    let source_port = socket.local_addr().unwrap().port();
    socket.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    socket.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    let SocketAddr::V4(destination) = destination else {
        panic!("fixture destination needs an IPv4 address");
    };
    let [a, b, c, d] = destination.ip().octets();
    let [p, q] = destination.port().to_be_bytes();
    socket
        .write_all(&[5, 1, 0, 1, a, b, c, d, p, q])
        .await
        .unwrap();
    let mut response = [0; 10];
    socket.read_exact(&mut response).await.unwrap();
    assert_eq!(response[1], 0, "{response:?}");

    let mut stream = tls.connect(Box::new(socket)).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut echoed = [0; 4];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
    active_connection(controller, source_port).await["chains"][0]
        .as_str()
        .unwrap()
        .to_string()
}

async fn active_connection(controller: u16, source_port: u16) -> Value {
    let (status, body) = controller_request(controller, "GET", "/connections", "").await;
    assert_eq!(status, 200, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    let port = source_port.to_string();
    let connection = body["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connection| {
            let candidate = &connection["metadata"]["sourcePort"];
            candidate == &port || candidate == source_port
        })
        .unwrap_or_else(|| panic!("flow from port {port} was missing: {body}"));
    connection.clone()
}

#[tokio::test]
async fn sniffer_skips_addresses_before_tcp_and_quic_classification() {
    use meow_common::{Metadata, Network};
    use meow_transport::tls::server::{TlsServer, TlsServerConfig};
    use meow_transport::tls::{TlsConfig, TlsLayer};

    timeout(Duration::from_secs(30), async {
        let home = tempfile::tempdir().unwrap();
        let controller = loopback::tcp_port();
        let mixed = loopback::tcp_port();
        let host = "sni.example.test";
        let cert = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
        let server = TlsServer::new(&TlsServerConfig {
            certificate_chain_pem: cert.cert.pem().into_bytes(),
            private_key_pem: cert.key_pair.serialize_pem().into_bytes(),
            alpn: Vec::new(),
        })
        .unwrap();
        let client = TlsLayer::new(&TlsConfig {
            additional_roots: vec![cert.cert.der().to_vec()],
            ..TlsConfig::new(host)
        })
        .unwrap();
        let localhost = Ipv4Addr::LOCALHOST;
        let skipped = Ipv4Addr::new(127, 0, 0, 2);
        let origin = tls_sniff_origin(Ipv4Addr::new(127, 0, 0, 3), server.clone()).await;
        let skipped_origin = tls_sniff_origin(skipped, server).await;
        let clients = home.path().join("clients.yaml");
        let targets = home.path().join("targets.yaml");
        std::fs::write(&clients, "payload: ['192.0.2.0/24']\n").unwrap();
        std::fs::write(
            &targets,
            "payload: ['DOMAIN,sni.example.test', 'IP-CIDR,198.51.100.0/24']\n",
        )
        .unwrap();
        let config = json!({
            "external-controller": format!("127.0.0.1:{controller}"),
            "mixed-port": mixed,
            "sniffer": {
                "enable": true,
                "timeout": 1500,
                "skip-src-address": ["127.0.0.2/32", "2001:db8:1::/64", "Rule-Set:CLIENTS"],
                "skip-dst-address": ["127.0.0.2/32", "2001:db8:2::/64", "rule-set:TARGETS"],
                "sniff": {
                    "TLS": {"ports": [origin.port(), skipped_origin.port()]},
                    "HTTP": {"ports": [80]},
                    "QUIC": {"ports": [443]},
                },
            },
            "rule-providers": {
                "CLIENTS": {"type": "file", "behavior": "ipcidr", "path": clients},
                "TARGETS": {"type": "file", "behavior": "classical", "path": targets},
            },
            "proxies": [
                {"name": "SNI", "type": "direct"},
                {"name": "ORIGINAL", "type": "direct"},
            ],
            "rules": [format!("DOMAIN,{host},SNI"), "MATCH,ORIGINAL"],
        });
        let path = home.path().join("config.yaml");
        std::fs::write(&path, config.to_string()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
        command
            .arg("-d")
            .arg(home.path())
            .arg("-f")
            .arg(&path)
            .env("MEOW_RUNTIME_DIR", home.path().join("runtime"));
        let mut core = loopback::spawn_command(command, home.path(), controller).await;

        let included = sniffed_connection(controller, mixed, localhost, origin, &client).await;
        assert_eq!(included, "SNI");
        for (source, destination) in [(skipped, origin), (localhost, skipped_origin)] {
            let route = sniffed_connection(controller, mixed, source, destination, &client).await;
            assert_eq!(route, "ORIGINAL", "excluded {source} -> {destination}");
        }

        for (name, file, payload, expected) in [
            (
                "CLIENTS",
                &clients,
                "payload: ['127.0.0.1/32']\n",
                "ORIGINAL",
            ),
            ("CLIENTS", &clients, "payload: ['192.0.2.0/24']\n", "SNI"),
            (
                "TARGETS",
                &targets,
                "payload: ['IP-CIDR,127.0.0.3/32']\n",
                "ORIGINAL",
            ),
        ] {
            std::fs::write(file, payload).unwrap();
            let (status, error) =
                controller_request(controller, "PUT", &format!("/providers/rules/{name}"), "")
                    .await;
            assert_eq!(status, 204, "{name}: {error}");
            let route = sniffed_connection(controller, mixed, localhost, origin, &client).await;
            assert_eq!(route, expected, "refreshed {name}");
        }

        let raw = meow_config::parse_raw_yaml(&config.to_string()).unwrap();
        let sniffer =
            meow_listener::SnifferRuntime::new(meow_config::sniffer_config_from_raw(&raw).unwrap());
        for (source, destination, eligible) in [
            (None, "127.0.0.1", true),
            (None, "127.0.0.2", false),
            (Some("127.0.0.2"), "127.0.0.1", false),
            (None, "2001:db8:2::1", false),
            (Some("2001:db8:1::1"), "2001:db8:3::1", false),
            (Some("2001:db8:4::1"), "2001:db8:3::1", true),
        ] {
            let mut metadata = Metadata {
                network: Network::Udp,
                dst_port: 443,
                src_ip: source.map(|ip| ip.parse().unwrap()),
                dst_ip: Some(destination.parse().unwrap()),
                ..Metadata::default()
            };
            assert_eq!(
                sniffer.wants_quic(&metadata),
                eligible,
                "{source:?} -> {destination}"
            );
            metadata.network = Network::Tcp;
            metadata.dst_port = 80;
            sniffer.sniff_bytes(
                b"GET / HTTP/1.1\r\nHost: sni.example.test\r\n\r\n",
                &mut metadata,
            );
            let sniffed = if eligible { host } else { "" };
            assert_eq!(metadata.sniff_host, sniffed, "{source:?} -> {destination}");
        }
        core.kill().await.unwrap();
    })
    .await
    .expect("address sniffer verification timed out");
}

const SNIFF_ORIGIN_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";

fn sniff_destination_origin(listener: TcpListener, tls: meow_transport::tls::server::TlsServer) {
    let IpAddr::V4(ip) = listener.local_addr().unwrap().ip() else {
        panic!("fixture origin needs an IPv4 address");
    };
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                let mut first = [0];
                if stream.peek(&mut first).await.unwrap() == 0 {
                    return;
                }
                if first == [0x16] {
                    let mut stream = tls.accept(Box::new(stream)).await.unwrap();
                    let mut probe = [0; 4];
                    stream.read_exact(&mut probe).await.unwrap();
                    stream.write_all(&ip.octets()).await.unwrap();
                    let _ = stream.read(&mut probe).await;
                } else {
                    let mut request = [0; 512];
                    if stream.read(&mut request).await.unwrap() > 0 {
                        stream.write_all(SNIFF_ORIGIN_RESPONSE).await.unwrap();
                        stream.write_all(&ip.octets()).await.unwrap();
                        let _ = stream.read(&mut request).await;
                    }
                }
            });
        }
    });
}

#[tokio::test]
async fn sniffer_protocol_override_preserves_original_when_disabled() {
    use meow_transport::tls::server::{TlsServer, TlsServerConfig};
    use meow_transport::tls::{TlsConfig, TlsLayer};
    use tokio::io::{AsyncBufReadExt, BufReader};

    timeout(Duration::from_secs(30), async {
        let original = Ipv4Addr::new(127, 0, 0, 3);
        let redirected = Ipv4Addr::new(127, 0, 0, 2);
        let listener = TcpListener::bind((original, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let second = TcpListener::bind((redirected, address.port())).await.unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["sni.example.test".into()]).unwrap();
        let server = TlsServer::new(&TlsServerConfig {
            certificate_chain_pem: cert.cert.pem().into_bytes(),
            private_key_pem: cert.key_pair.serialize_pem().into_bytes(),
            alpn: Vec::new(),
        })
        .unwrap();
        let client = TlsLayer::new(&TlsConfig {
            additional_roots: vec![cert.cert.der().to_vec()],
            ..TlsConfig::new("sni.example.test")
        })
        .unwrap();
        sniff_destination_origin(listener, server.clone());
        sniff_destination_origin(second, server);

        for (global, tls_override, http_override, tls_ip, http_ip) in [
            (true, Some(false), None, original, None),
            (false, None, Some(true), original, Some(redirected)),
            (true, None, Some(false), redirected, Some(original)),
        ] {
            let home = tempfile::tempdir().unwrap();
            let controller = loopback::tcp_port();
            let mixed = loopback::tcp_port();
            let mut protocols = json!({ "TLS": {"ports": [address.port()]} });
            if let Some(value) = tls_override {
                protocols["TLS"]["override-destination"] = json!(value);
            }
            if let Some(value) = http_override {
                protocols["HTTP"] = json!({"ports": [address.port()], "override-destination": value});
            }
            let mut config = json!({
                "external-controller": format!("127.0.0.1:{controller}"),
                "mixed-port": mixed,
                "sniffer": {
                    "enable": true,
                    "timeout": 1500,
                    "override-destination": global,
                    "sniff": protocols,
                },
                "hosts": {"sni.example.test": redirected, "host.example.test": redirected},
                "dns": {
                    "enable": true,
                    "nameserver": ["rcode://refused"],
                    "use-system-hosts": false,
                },
                "proxy-groups": [
                    {"name": "TLS-HOST", "type": "select", "proxies": ["DIRECT"]},
                    {"name": "HTTP-HOST", "type": "select", "proxies": ["DIRECT"]},
                ],
                "rules": ["DOMAIN,sni.example.test,TLS-HOST", "DOMAIN,host.example.test,HTTP-HOST", "MATCH,DIRECT"],
            });
            if tls_override == Some(false) {
                config["dns"]["direct-nameserver"] = json!(["rcode://refused"]);
            }
            let path = home.path().join("config.yaml");
            std::fs::write(&path, config.to_string()).unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_meow"));
            command
                .arg("-d")
                .arg(home.path())
                .arg("-f")
                .arg(&path)
                .env("MEOW_RUNTIME_DIR", home.path().join("runtime"));
            let mut core = loopback::spawn_command(command, home.path(), controller).await;

            let (stream, reply) = loopback::socks_request(mixed, 1, address).await;
            assert_eq!(reply[1], 0, "{reply:?}");
            let source_port = stream.local_addr().unwrap().port();
            let mut stream = client.connect(Box::new(stream)).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut destination = [0; 4];
            stream.read_exact(&mut destination).await.unwrap();
            assert_eq!(Ipv4Addr::from(destination), tls_ip, "TLS global={global} local={tls_override:?}");
            let entry = active_connection(controller, source_port).await;
            assert_eq!(entry["chains"], json!(["DIRECT", "TLS-HOST"]), "{entry}");
            if tls_ip == original {
                assert_eq!(entry["metadata"]["destinationIP"], original.to_string(), "{entry}");
                assert_eq!(entry["metadata"]["sniffHost"], "sni.example.test", "{entry}");
            }
            drop(stream);

            if let Some(expected) = http_ip {
                for (request, expected_ip, route) in [
                    (&b"GET / HTTP/1.1\r\nHost: host.example.test\r\n\r\n"[..], expected, "HTTP-HOST"),
                    (&b"GET / HTTP/1.1\r\nHost: 127.0.0.2\r\n\r\n"[..], expected, "DIRECT"),
                    (&b"not an HTTP request"[..], original, "DIRECT"),
                ] {
                    let (mut stream, reply) = loopback::socks_request(mixed, 1, address).await;
                    assert_eq!(reply[1], 0, "{reply:?}");
                    let source_port = stream.local_addr().unwrap().port();
                    stream.write_all(request).await.unwrap();
                    let mut head = vec![0; SNIFF_ORIGIN_RESPONSE.len()];
                    stream.read_exact(&mut head).await.unwrap();
                    assert_eq!(head, SNIFF_ORIGIN_RESPONSE);
                    stream.read_exact(&mut destination).await.unwrap_or_else(|error| {
                        let log = std::fs::read_to_string(home.path().join("process.log")).unwrap_or_default();
                        panic!("HTTP over SOCKS5 global={global} local={http_override:?} route={route}: {error}\n{log}");
                    });
                    assert_eq!(Ipv4Addr::from(destination), expected_ip, "HTTP global={global} local={http_override:?}");
                    let entry = active_connection(controller, source_port).await;
                    assert_eq!(entry["chains"].as_array().unwrap().last().unwrap(), route, "{entry}");
                }

                let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed)).await.unwrap();
                let request = format!("GET http://{address}/ HTTP/1.1\r\nHost: host.example.test\r\n\r\n");
                stream.write_all(request.as_bytes()).await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert!(line.starts_with("HTTP/1.1 200 "), "{line}");
                while line != "\r\n" {
                    line.clear();
                    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                }
                stream.read_exact(&mut destination).await.unwrap();
                assert_eq!(Ipv4Addr::from(destination), expected, "plain HTTP proxy destination");
            }
            core.kill().await.unwrap();
        }
    })
    .await
    .expect("per-protocol sniffer verification timed out");
}
