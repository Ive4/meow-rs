use flclash::ipc::{read_frame, write_frame};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    process::Command,
};

#[cfg(windows)]
#[path = "support/windows_tun.rs"]
mod windows_tun;

async fn request<S: AsyncRead + AsyncWrite + Unpin>(
    host: &mut S,
    id: &str,
    method: &str,
    arguments: Value,
) -> Value {
    write_frame(
        host,
        &serde_json::to_vec(&json!({"id":id,"method":method,"arguments":arguments})).unwrap(),
    )
    .await
    .unwrap();
    loop {
        let bytes = tokio::time::timeout(Duration::from_secs(10), read_frame(host))
            .await
            .unwrap()
            .unwrap();
        let response: Value = serde_json::from_slice(&bytes).unwrap();
        if response["id"] == id {
            return response;
        }
    }
}

async fn start_core(_home: &Path) -> (impl AsyncRead + AsyncWrite + Unpin, tokio::process::Child) {
    #[cfg(windows)]
    let address = format!(r"\\.\pipe\FlClashCore_{}", uuid::Uuid::new_v4().simple());
    #[cfg(windows)]
    let server = tokio::net::windows::named_pipe::ServerOptions::new()
        .first_pipe_instance(true)
        .create(&address)
        .unwrap();
    #[cfg(unix)]
    let address = _home.join("Core.sock").to_string_lossy().into_owned();
    #[cfg(unix)]
    let server = tokio::net::UnixListener::bind(&address).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_FlClashCore"))
        .arg(&address)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = child.id().unwrap();
    eprintln!("test-owned Core pid={pid}");
    #[cfg(windows)]
    let host = {
        tokio::time::timeout(Duration::from_secs(10), server.connect())
            .await
            .unwrap()
            .unwrap();
        server
    };
    #[cfg(unix)]
    let host = tokio::time::timeout(Duration::from_secs(10), server.accept())
        .await
        .unwrap()
        .unwrap()
        .0;
    (host, child)
}

#[tokio::test]
async fn core_process_preserves_config_and_spills_large_responses() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    std::fs::write(
        &config,
        "mode: direct\n# keep existing user configuration\n",
    )
    .unwrap();
    let original = std::fs::read(&config).unwrap();
    let (mut host, mut child) = start_core(directory.path()).await;
    let pid = child.id().unwrap();
    let init = request(
        &mut host,
        "init",
        "initClash",
        json!({"home-dir":directory.path(),"version":1}),
    )
    .await;
    assert_eq!(init["result"], true, "{init}");
    assert_eq!(std::fs::read(&config).unwrap(), original);
    let profile = directory.path().join("large.yaml");
    let entries = (0..50_000)
        .map(|index| format!("  - DOMAIN-SUFFIX,entry-{index}.example,DIRECT\n"))
        .collect::<String>();
    std::fs::write(&profile, format!("mode: rule\nrules:\n{entries}")).unwrap();
    let response = request(&mut host, "large", "getConfig", json!(profile)).await;
    let spilled = std::path::PathBuf::from(
        response["file"]
            .as_str()
            .expect("large response should spill"),
    );
    assert_eq!(
        spilled.parent().unwrap(),
        directory.path().join("responses")
    );
    assert!(response["result"].is_null());
    let response: Value = serde_json::from_slice(&std::fs::read(&spilled).unwrap()).unwrap();
    assert_eq!(response["id"], "large");
    assert_eq!(
        response["result"]["rules"].as_array().unwrap().len(),
        50_000
    );
    let stopped = request(&mut host, "shutdown", "shutdown", Value::Null).await;
    assert_eq!(stopped["result"], true);
    drop(host);
    let exit = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(exit.success(), "test-owned Core {pid} exited with {exit}");
}

async fn socks_request(
    port: u16,
    command: u8,
    target: std::net::SocketAddrV4,
) -> (tokio::net::TcpStream, std::net::SocketAddrV4) {
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    let mut command_bytes = vec![5, command, 0, 1];
    command_bytes.extend_from_slice(&target.ip().octets());
    command_bytes.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&command_bytes).await.unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let returned_ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let returned_port = u16::from_be_bytes([reply[8], reply[9]]);
    (
        stream,
        std::net::SocketAddrV4::new(returned_ip, returned_port),
    )
}

async fn socks_tcp_echo(port: u16, target: std::net::SocketAddrV4, payload: &[u8]) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(10), async {
        let (mut stream, _) = socks_request(port, 1, target).await;
        stream.write_all(payload).await.unwrap();
        let mut echo = vec![0; payload.len()];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, payload);
    })
    .await
    .expect("SOCKS5 TCP echo");
}

#[tokio::test]
async fn core_process_applies_sniffer_address_rule_sets() {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use tokio::net::TcpListener;

    let directory = tempfile::tempdir().unwrap();
    let provider = directory.path().join("local-sources.yaml");
    std::fs::write(&provider, "payload:\n  - '127.0.0.1/32'\n").unwrap();
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, origin.local_addr().unwrap().port());
    let mixed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = json!({
        "mixed-port": mixed,
        "mode": "rule",
        "rule-providers": { "LOCAL": { "type": "file", "behavior": "ipcidr", "path": provider } },
        "sniffer": {
            "enable": true,
            "skip-src-address": ["rule-set:LOCAL"],
            "sniff": { "HTTP": { "ports": [target.port()] } },
        },
        "rules": ["DOMAIN,sni.example.test,REJECT", "MATCH,DIRECT"],
    });
    std::fs::write(directory.path().join("config.yaml"), config.to_string()).unwrap();

    let (mut host, mut child) = start_core(directory.path()).await;
    let init = request(
        &mut host,
        "init",
        "initClash",
        json!({"home-dir":directory.path(),"version":1}),
    )
    .await;
    assert_eq!(init["result"], true, "{init}");
    let applied = request(&mut host, "setup", "setupConfig", json!({})).await;
    assert_eq!(applied["result"], "", "{applied}");
    let started = request(&mut host, "listen", "startListener", Value::Null).await;
    assert_eq!(started["result"], true, "{started}");

    let echo = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let (mut reader, mut writer) = stream.split();
        tokio::io::copy(&mut reader, &mut writer).await.unwrap();
    });
    socks_tcp_echo(
        mixed,
        target,
        b"GET / HTTP/1.1\r\nHost: sni.example.test\r\n\r\n",
    )
    .await;
    let stopped = request(&mut host, "shutdown", "shutdown", Value::Null).await;
    assert_eq!(stopped["result"], true, "{stopped}");
    drop(host);
    let exit = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(exit.success(), "{exit}");
    tokio::time::timeout(Duration::from_secs(10), echo)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_process_forwards_wireguard_tcp_and_udp() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use meow_common::{DnsMode, TunnelMode};
    use meow_dns::Resolver;
    use meow_listener::{WgListenerSpec, WgPeerSpec, WireGuardListener};
    use meow_trie::DomainTrie;
    use meow_tunnel::Tunnel;
    use meow_wireguard::x25519::{PublicKey, StaticSecret};
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::Arc;
    use tokio::net::{TcpListener, UdpSocket};

    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    let endpoint = WireGuardListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let endpoint_port = endpoint.local_addr().unwrap().port();
    let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let peer_secret = StaticSecret::from([0x5e; 32]);
    let client_secret = StaticSecret::from([0xa0; 32]);
    let mut document = json!({
        "mixed-port": port,
        "mode": "rule",
        "strict": true,
        "proxies": [{
            "name": "wg-local",
            "type": "wireguard",
            "server": "127.0.0.1",
            "port": endpoint_port,
            "ip": "10.0.0.2",
            "private-key": STANDARD.encode(client_secret.to_bytes()),
            "public-key": STANDARD.encode(PublicKey::from(&peer_secret).to_bytes()),
            "udp": true,
        }],
        "rules": ["MATCH,wg-local"],
    });
    std::fs::write(&config, serde_json::to_vec(&document).unwrap()).unwrap();

    let (mut host, mut child) = start_core(directory.path()).await;
    let init = request(
        &mut host,
        "init",
        "initClash",
        json!({"home-dir":directory.path(),"version":1}),
    )
    .await;
    assert_eq!(init["result"], true, "{init}");
    let validated = request(&mut host, "validate", "validateConfig", json!(&config)).await;
    assert_eq!(
        validated["result"], "",
        "standard WireGuard profile: {validated}"
    );
    let applied = request(&mut host, "setup", "setupConfig", json!({})).await;
    assert_eq!(applied["result"], "", "{applied}");

    let resolver = Resolver::new(
        vec![],
        vec![],
        DnsMode::Normal,
        DomainTrie::new(),
        false,
        true,
    );
    let peer_tunnel = Tunnel::new(Arc::new(resolver));
    peer_tunnel.set_mode(TunnelMode::Direct);
    let peer_stats = peer_tunnel.statistics().clone();
    let peer_config = WgListenerSpec {
        private_key: peer_secret.to_bytes(),
        peers: vec![WgPeerSpec {
            public_key: PublicKey::from(&client_secret).to_bytes(),
            preshared_key: None,
            allowed_ips: vec!["10.0.0.2/32".parse().unwrap()],
            name: "fixture".into(),
            reserved: None,
        }],
        mtu: 1420,
        udp: true,
        udp_timeout: Duration::from_secs(30),
    };
    let _peer = WireGuardListener::new(peer_tunnel, peer_config, "wg-test".into())
        .spawn(endpoint)
        .unwrap();
    let started = request(&mut host, "listen", "startListener", Value::Null).await;
    assert_eq!(started["result"], true, "{started}");

    let tcp_echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tcp_target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, tcp_echo.local_addr().unwrap().port());
    tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = tcp_echo.accept().await.unwrap();
            let (mut reader, mut writer) = stream.split();
            tokio::io::copy(&mut reader, &mut writer).await.unwrap();
        }
    });
    socks_tcp_echo(port, tcp_target, b"wireguard-tcp-before-update").await;
    let after_tcp = peer_stats.snapshot();
    assert!(after_tcp.0 > 0 && after_tcp.1 > 0, "{after_tcp:?}");

    let udp_echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let udp_target = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut bytes = [0; 512];
        while let Ok((n, from)) = udp_echo.recv_from(&mut bytes).await {
            if udp_echo.send_to(&bytes[..n], from).await.is_err() {
                break;
            }
        }
    });
    let (_control, relay) = tokio::time::timeout(
        Duration::from_secs(10),
        socks_request(port, 3, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
    )
    .await
    .unwrap();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = SocketAddrV4::new(Ipv4Addr::LOCALHOST, relay.port());
    let mut datagram = vec![0, 0, 0, 1, 127, 0, 0, 1];
    datagram.extend_from_slice(&udp_target.port().to_be_bytes());
    datagram.extend_from_slice(b"wireguard-udp");
    let mut reply = [0; 512];
    let (n, source) = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            client.send_to(&datagram, relay).await.unwrap();
            match tokio::time::timeout(Duration::from_millis(200), client.recv_from(&mut reply))
                .await
            {
                Ok(result) => break result.unwrap(),
                Err(_) => continue,
            }
        }
    })
    .await
    .expect("SOCKS5 UDP echo through WireGuard");
    assert_eq!(source, std::net::SocketAddr::V4(relay));
    assert_eq!(&reply[..n], datagram.as_slice());
    let after_udp = peer_stats.snapshot();
    assert!(
        after_udp.0 > after_tcp.0 && after_udp.1 > after_tcp.1,
        "{after_udp:?}"
    );

    let committed = std::fs::read(&config).unwrap();
    document["proxies"][0]["private-key"] = json!("invalid-key");
    let rejected = request(
        &mut host,
        "invalid",
        "updateConfig",
        json!({"proxies": document["proxies"]}),
    )
    .await;
    assert!(
        rejected["result"]
            .as_str()
            .is_some_and(|message| message.contains("private-key") && message.contains("base64")),
        "{rejected}"
    );
    assert_eq!(std::fs::read(&config).unwrap(), committed);
    socks_tcp_echo(port, tcp_target, b"wireguard-tcp-after-update").await;
    let after_reject = peer_stats.snapshot();
    assert!(
        after_reject.0 > after_udp.0 && after_reject.1 > after_udp.1,
        "{after_reject:?}"
    );

    let stopped = request(&mut host, "shutdown", "shutdown", Value::Null).await;
    assert_eq!(stopped["result"], true);
    drop(host);
    let exit = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(exit.success());
}

#[cfg(windows)]
#[tokio::test]
async fn windows_tun_core_requires_the_expected_host_and_the_packaged_driver() {
    use std::process::Stdio;
    use tokio::net::windows::named_pipe::ServerOptions;

    let directory = tempfile::tempdir().unwrap();
    let staged = directory.path().join("core");
    std::fs::create_dir(&staged).unwrap();
    let executable = staged.join("FlClashCore.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_FlClashCore"), &executable).unwrap();
    std::fs::write(directory.path().join("wintun.dll"), b"working directory").unwrap();
    let host_pid = std::process::id();
    for (expected_pid, expected_error) in [
        (u32::MAX, "Unexpected Windows TUN pipe server process"),
        (host_pid, "Verify the packaged Windows TUN driver"),
    ] {
        let address = format!(r"\\.\pipe\FlClashCore_{}", uuid::Uuid::new_v4());
        let _host = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&address)
            .unwrap();
        let child = Command::new(&executable)
            .current_dir(directory.path())
            .arg(&address)
            .args(["--ephemeral-rewrite", "--windows-tun-session"])
            .arg(uuid::Uuid::new_v4().to_string())
            .arg("--windows-tun-host-pid")
            .arg(expected_pid.to_string())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let output = tokio::time::timeout(Duration::from_secs(7), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains(expected_error), "{stderr}");
    }
}
