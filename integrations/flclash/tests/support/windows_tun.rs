use super::request;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{RData, RecordType},
    serialize::binary::BinEncodable,
};
use serde_json::{json, Value};
use std::{net::Ipv4Addr, path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        windows::named_pipe::{NamedPipeServer, ServerOptions},
        TcpListener, TcpStream, UdpSocket,
    },
    process::Command,
    time::timeout,
};

const CAPTURED: &str = "10.17.88.10";
const EXCLUDED: &str = "10.17.88.11";
const TUN_DNS: &str = "198.18.17.2";
const PAYLOAD: &[u8] = b"test-owned Wintun traffic";
const TIMEOUT: Duration = Duration::from_secs(15);

async fn windows_network_state(adapter: &str) -> Value {
    let script = format!(
        r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$capture = Find-NetRoute -RemoteIPAddress '{CAPTURED}' | Where-Object DestinationPrefix
$exclude = Find-NetRoute -RemoteIPAddress '{EXCLUDED}' | Where-Object DestinationPrefix
$adapter = Get-NetAdapter -Name '{adapter}' -ErrorAction SilentlyContinue
$dns = Get-DnsClientServerAddress -InterfaceIndex $exclude.InterfaceIndex -AddressFamily IPv4
$metric = Get-NetIPInterface -InterfaceIndex $exclude.InterfaceIndex -AddressFamily IPv4
$state = @{{
    captured = $capture.InterfaceAlias
    excluded = $exclude.InterfaceAlias
    upstreamDns = @($dns.ServerAddresses)
    upstreamMetric = $metric.InterfaceMetric
    adapterPresent = [bool]$adapter
    routes = @(Get-NetRoute -AddressFamily IPv4 | Where-Object InterfaceAlias -eq '{adapter}' |
        Select-Object -ExpandProperty DestinationPrefix | Sort-Object)
    tunDns = @()
}}
if ($adapter) {{
    $state.tunDns = @((Get-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4).ServerAddresses)
}}
ConvertTo-Json -InputObject $state -Compress
"#
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "inspect routes and DNS: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

async fn apply_profile(
    host: &mut NamedPipeServer,
    profile: &Value,
    expected: Value,
    revision: &str,
) -> Value {
    let compiled = request(
        host,
        "compile",
        "buildProfile",
        json!({"rewrite":{"sources":[{"id":"1","yaml":profile.to_string()}]}}),
    )
    .await;
    assert!(compiled["result"]["document"].is_object(), "{compiled}");
    request(
        host,
        "install",
        "setupConfig",
        json!({"rewrite":{
            "expected":expected,"revision":revision,"document":compiled["result"]["document"]
        }}),
    )
    .await
}

async fn check_dns() {
    let mut query = Message::new(17, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        "tun-fixture.test.".parse().unwrap(),
        RecordType::A,
    ));
    let wire = query.to_bytes().unwrap();
    let resolver = (TUN_DNS, 53);
    let client = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    client.connect(resolver).await.unwrap();
    client.send(&wire).await.unwrap();
    let mut datagram = [0; 512];
    let size = client.recv(&mut datagram).await.unwrap();
    assert_dns(&datagram[..size]);

    let mut stream = TcpStream::connect(resolver).await.unwrap();
    stream
        .write_u16(wire.len().try_into().unwrap())
        .await
        .unwrap();
    stream.write_all(&wire).await.unwrap();
    let mut reply = vec![0; stream.read_u16().await.unwrap().into()];
    stream.read_exact(&mut reply).await.unwrap();
    assert_dns(&reply);
}

fn assert_dns(wire: &[u8]) {
    let reply = Message::from_vec(wire).unwrap();
    assert_eq!(reply.metadata.id, 17);
    let expected = RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(192, 0, 2, 17)));
    assert!(reply.answers.iter().any(|answer| answer.data == expected));
}

#[tokio::test]
#[ignore = "requires an isolated Windows guest, Administrator and the packaged Wintun DLL"]
async fn windows_tun_routes_and_restore() {
    let directory = tempfile::tempdir().unwrap();
    let session = uuid::Uuid::new_v4();
    let adapter = format!("FlClashX-{session}");
    let address = format!(r"\\.\pipe\FlClashCore_{session}");
    let mut host = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&address)
        .unwrap();
    let packaged = std::env::current_exe()
        .unwrap()
        .with_file_name("FlClashCore.exe");
    let executable = if packaged.is_file() {
        &packaged
    } else {
        Path::new(env!("CARGO_BIN_EXE_FlClashCore"))
    };
    let mut child = Command::new(executable)
        .arg(&address)
        .args(["--ephemeral-rewrite", "--windows-tun-session"])
        .arg(session.to_string())
        .arg("--windows-tun-host-pid")
        .arg(std::process::id().to_string())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    timeout(TIMEOUT, host.connect()).await.unwrap().unwrap();
    let init = request(
        &mut host,
        "init",
        "initClash",
        json!({"home-dir":directory.path()}),
    )
    .await;
    assert_eq!(init["result"]["runtime-storage"], "memory", "{init}");

    // Only the SOCKS peer can echo this address. The guest has no origin at CAPTURED.
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let profile = json!({
        "mode": "rule",
        "proxies": [{"name":"echo","type":"socks5","server":"127.0.0.1",
            "port":peer.local_addr().unwrap().port(),"udp":true}],
        "rules": ["MATCH,echo"],
        "hosts": {"tun-fixture.test":"192.0.2.17"},
        "dns": {"enable":true,"use-hosts":true,"enhanced-mode":"redir-host",
            "nameserver":["rcode://name_error"]},
        "tun": {"enable":true,"auto-route":true,"stack":"mixed","inet4-address":"198.18.17.1/30",
            "route-address":[format!("{CAPTURED}/31")],"route-exclude-address":[format!("{EXCLUDED}/32")],
            "dns-hijack":["any:53"]},
    });
    let pristine = windows_network_state(&adapter).await;
    assert_eq!(pristine["adapterPresent"], false, "{pristine}");
    assert_eq!(pristine["routes"], json!([]), "{pristine}");
    let mut bad = profile.clone();
    let missing_interface = format!("absent-{session}");
    bad["tun"]["outbound-interface"] = json!(missing_interface);
    let installed = apply_profile(&mut host, &bad, Value::Null, "1").await;
    assert_eq!(installed["result"]["runningRevision"], "1", "{installed}");
    let failed = request(&mut host, "fail", "startListener", Value::Null).await;
    assert!(
        failed["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains(&missing_interface)),
        "{failed}"
    );
    assert_eq!(windows_network_state(&adapter).await, pristine);
    eprintln!("failed startup left routes and DNS as found");

    let installed = apply_profile(&mut host, &profile, json!("1"), "2").await;
    assert_eq!(installed["result"]["runningRevision"], "2", "{installed}");
    let started = request(&mut host, "start", "startListener", Value::Null).await;
    assert_eq!(started["result"], true, "{started}");
    let active = windows_network_state(&adapter).await;
    assert_eq!(active["adapterPresent"], true, "{active}");
    assert_eq!(active["captured"], adapter, "{active}");
    assert_eq!(active["excluded"], pristine["excluded"], "{active}");
    assert_eq!(active["upstreamDns"], pristine["upstreamDns"], "{active}");
    assert_eq!(
        active["upstreamMetric"], pristine["upstreamMetric"],
        "{active}"
    );
    assert_eq!(active["tunDns"], json!([TUN_DNS]), "{active}");

    let routes = active["routes"].as_array().unwrap();
    assert!(
        routes.contains(&json!(format!("{CAPTURED}/32"))),
        "{active}"
    );
    assert!(
        !routes.contains(&json!(format!("{EXCLUDED}/32"))),
        "{active}"
    );
    check_traffic(&peer, &udp_peer).await;
    eprintln!("captured TCP, UDP and DNS; excluded LAN address kept its upstream route");

    let rejected = apply_profile(&mut host, &bad, json!("2"), "3").await;
    assert!(
        rejected["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains(&missing_interface)),
        "{rejected}"
    );
    let snapshot = request(&mut host, "snapshot", "getConfigSnapshot", Value::Null).await;
    assert_eq!(snapshot["result"]["runningRevision"], "2", "{snapshot}");
    assert_eq!(windows_network_state(&adapter).await, active);
    check_traffic(&peer, &udp_peer).await;
    eprintln!("failed replacement restored the running revision, routes, DNS and traffic");

    let stopped = request(&mut host, "stop", "stopListener", Value::Null).await;
    assert_eq!(stopped["result"], true, "{stopped}");
    assert_eq!(windows_network_state(&adapter).await, pristine);
    let restarted = request(&mut host, "restart", "startListener", Value::Null).await;
    assert_eq!(restarted["result"], true, "{restarted}");
    assert_eq!(windows_network_state(&adapter).await, active);
    let shutdown = request(&mut host, "shutdown", "shutdown", Value::Null).await;
    assert_eq!(shutdown["result"], true, "{shutdown}");
    drop(host);
    assert!(timeout(TIMEOUT, child.wait())
        .await
        .unwrap()
        .unwrap()
        .success());
    assert_eq!(windows_network_state(&adapter).await, pristine);
    eprintln!("clean stop and live Core shutdown restored routes and DNS");
}

async fn check_traffic(peer: &TcpListener, udp_peer: &UdpSocket) {
    let port = 17717_u16;
    let mut target = CAPTURED.parse::<Ipv4Addr>().unwrap().octets().to_vec();
    target.extend_from_slice(&port.to_be_bytes());
    let echo = async {
        for command in [1, 3] {
            let (mut stream, _) = peer.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[5, command, 0, 1]);
            let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
            reply.extend_from_slice(&udp_peer.local_addr().unwrap().port().to_be_bytes());
            stream.write_all(&reply).await.unwrap();
            if command == 1 {
                assert_eq!(&request[4..], target);
                let mut data = vec![0; PAYLOAD.len()];
                stream.read_exact(&mut data).await.unwrap();
                assert_eq!(data, PAYLOAD);
                stream.write_all(&data).await.unwrap();
            } else {
                let mut data = [0; 512];
                let (size, from) = udp_peer.recv_from(&mut data).await.unwrap();
                assert_eq!(&data[..4], &[0, 0, 0, 1]);
                assert_eq!(&data[4..10], target);
                assert_eq!(&data[10..size], PAYLOAD);
                udp_peer.send_to(&data[..size], from).await.unwrap();
            }
        }
    };
    let traffic = async {
        let mut tcp = TcpStream::connect((CAPTURED, port)).await.unwrap();
        tcp.write_all(PAYLOAD).await.unwrap();
        let mut data = [0; PAYLOAD.len()];
        tcp.read_exact(&mut data).await.unwrap();
        assert_eq!(data, PAYLOAD);

        let udp = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        udp.connect((CAPTURED, port)).await.unwrap();
        udp.send(PAYLOAD).await.unwrap();
        assert_eq!(udp.recv(&mut data).await.unwrap(), PAYLOAD.len());
        assert_eq!(data, PAYLOAD);
    };
    timeout(TIMEOUT, async { tokio::join!(echo, traffic) })
        .await
        .expect("TCP and UDP through Wintun and the local SOCKS5 peer");
    timeout(TIMEOUT, check_dns())
        .await
        .expect("UDP and TCP DNS queries through Wintun");
}
