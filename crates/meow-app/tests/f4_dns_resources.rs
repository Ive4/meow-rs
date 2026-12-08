#![cfg(feature = "dns-server")]

#[allow(dead_code)]
#[path = "support/outbound_loopback.rs"]
mod loopback;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use meow_dns::DnsClient;
use meow_rules::mrs_parser::{write_geosite_mrs, GeositePayload};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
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

async fn replace_config(controller: u16, config: &Value) -> (u16, String) {
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, controller))
        .await
        .unwrap();
    let body = json!({ "payload": config.to_string() }).to_string();
    let request = format!(
        "PUT /configs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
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
