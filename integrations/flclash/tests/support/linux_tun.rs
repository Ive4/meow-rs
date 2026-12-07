use super::{call, setup};
use flclash::core::Core;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{rdata::A, RData, RecordType},
    serialize::binary::BinEncodable,
};
use serde_json::{json, Value};
use std::{fs, io, net::Ipv4Addr, process::Command, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

const CAPTURED: &str = "10.19.0.10";
const EXCLUDED: &str = "10.19.0.11";
const REJECTED: &str = "10.19.0.12";
const UPLINK: &str = "t19-uplink";
const TUN: &str = "m19tun";
const TUN_ADDRESS: &str = "198.18.19.1";
const DNS_ADDRESS: &str = "198.18.19.2";
const RESOLV_CONF: &str = "/etc/resolv.conf";
const DNS_BACKUP: &str = "/etc/resolv.conf.meow-backup";
const ECHO_PORT: u16 = 17719;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const PAYLOAD: &[u8] = b"meow Linux TUN fixture";

fn command(program: &str, args: &[&str]) -> Vec<u8> {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn ip(args: &[&str]) -> Value {
    let args = [&["-j"][..], args].concat();
    serde_json::from_slice(&command("ip", &args)).unwrap()
}

fn routed_device(address: &str) -> String {
    ip(&["-4", "route", "get", address])[0]["dev"]
        .as_str()
        .unwrap()
        .into()
}

#[derive(Debug, PartialEq)]
struct NetworkState {
    routes: Value,
    rules: Value,
    resolver: Vec<u8>,
    backup: Option<Vec<u8>>,
    tun_present: bool,
}

fn network_state() -> NetworkState {
    let backup = match fs::read(DNS_BACKUP) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => panic!("read DNS backup: {error}"),
    };
    NetworkState {
        routes: ip(&["-4", "route", "show", "table", "all"]),
        rules: ip(&["-4", "rule", "show"]),
        resolver: fs::read(RESOLV_CONF).unwrap(),
        backup,
        tun_present: ip(&["link", "show"])
            .as_array()
            .unwrap()
            .iter()
            .any(|link| link["ifname"] == TUN),
    }
}

fn profile(stack: &str) -> Value {
    json!({
        "mode": "rule",
        "rules": [format!("IP-CIDR,{CAPTURED}/32,DIRECT,no-resolve"), "MATCH,REJECT"],
        "hosts": {"tun-linux-fixture.test": "192.0.2.19"},
        "dns": {
            "enable": true,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.19.0/24",
            "fake-ip-filter": ["tun-linux-fixture.test"],
            "nameserver": ["rcode://name_error"],
            "use-hosts": true
        },
        "tun": {
            "enable": true,
            "device": TUN,
            "stack": stack,
            "auto-route": true,
            "outbound-interface": UPLINK,
            "inet4-address": format!("{TUN_ADDRESS}/30"),
            "dns-hijack": ["any:53"],
            "route-address": ["10.19.0.10/31", "10.19.0.12/32"],
            "route-exclude-address": [format!("{EXCLUDED}/32")]
        }
    })
}

async fn tcp_echo(address: &str) {
    timeout(IO_TIMEOUT, async {
        let mut socket = TcpStream::connect((address, ECHO_PORT)).await.unwrap();
        socket.write_all(PAYLOAD).await.unwrap();
        let mut echo = [0; PAYLOAD.len()];
        socket.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, PAYLOAD);
    })
    .await
    .unwrap_or_else(|_| panic!("TCP echo timed out at {address}"));
}

async fn udp_echo(address: &str) {
    timeout(IO_TIMEOUT, async {
        let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        socket.connect((address, ECHO_PORT)).await.unwrap();
        socket.send(PAYLOAD).await.unwrap();
        let mut echo = [0; 512];
        let len = socket.recv(&mut echo).await.unwrap();
        assert_eq!(&echo[..len], PAYLOAD);
    })
    .await
    .unwrap_or_else(|_| panic!("UDP echo timed out at {address}"));
}

async fn assert_rejected() {
    let read = timeout(IO_TIMEOUT, async {
        let mut socket = TcpStream::connect((REJECTED, ECHO_PORT)).await?;
        socket.write_all(PAYLOAD).await?;
        socket.read(&mut [0]).await
    })
    .await
    .expect("the REJECT rule should close the captured TCP connection");
    match read {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("the rejected peer was reachable: {other:?}"),
    }
}

fn assert_dns_answer(wire: &[u8]) {
    let reply = Message::from_vec(wire).unwrap();
    assert_eq!(reply.metadata.id, 19);
    let expected = RData::A(A(Ipv4Addr::new(192, 0, 2, 19)));
    assert!(reply.answers.iter().any(|answer| answer.data == expected));
}

async fn assert_dns_hijack() {
    let mut message = Message::new(19, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        "tun-linux-fixture.test.".parse().unwrap(),
        RecordType::A,
    ));
    let query = message.to_bytes().unwrap();
    timeout(IO_TIMEOUT, async {
        let udp = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        udp.connect((DNS_ADDRESS, 53)).await.unwrap();
        udp.send(&query).await.unwrap();
        let mut bytes = [0; 512];
        let len = udp.recv(&mut bytes).await.unwrap();
        assert_dns_answer(&bytes[..len]);

        let mut tcp = TcpStream::connect((DNS_ADDRESS, 53)).await.unwrap();
        tcp.write_u16(query.len().try_into().unwrap())
            .await
            .unwrap();
        tcp.write_all(&query).await.unwrap();
        let mut bytes = vec![0; tcp.read_u16().await.unwrap().into()];
        tcp.read_exact(&mut bytes).await.unwrap();
        assert_dns_answer(&bytes);
    })
    .await
    .expect("DNS over UDP and TCP through TUN");
}

fn assert_stack(stack: &str) {
    let sockets = command("ss", &["-Hltn4"]);
    let source = format!("{TUN_ADDRESS}:");
    let kernel_listener = String::from_utf8_lossy(&sockets)
        .split_whitespace()
        .any(|address| address.starts_with(&source));
    assert_eq!(kernel_listener, stack == "system", "requested {stack}");
}

async fn start(core: &Core) {
    let reply = call(core, "startListener", Value::Null).await;
    assert_eq!(reply["result"], true, "{reply}");
}

async fn stop(core: &Core) {
    let reply = call(core, "stopListener", Value::Null).await;
    assert_eq!(reply["result"], true, "{reply}");
}

fn assert_bind_failure(message: &Value) {
    assert!(
        message
            .as_str()
            .is_some_and(|error| error.contains("outbound interface 't19-missing' does not exist")),
        "{message}"
    );
}

#[tokio::test]
#[ignore = "requires the Linux network namespaces and root fixture in support/run_linux_tun.sh"]
async fn linux_tun_route_compatibility() {
    let baseline = network_state();
    assert!(!baseline.tun_present && baseline.backup.is_none());
    for address in [CAPTURED, EXCLUDED, REJECTED] {
        assert_eq!(routed_device(address), UPLINK);
        tcp_echo(address).await;
        udp_echo(address).await;
    }

    let home = tempfile::tempdir().unwrap();
    let core = Core::new();
    let reply = call(
        &core,
        "initClash",
        json!({"home-dir":home.path(),"version":35}),
    )
    .await;
    assert_eq!(reply["result"], true, "{reply}");

    let mut invalid = profile("lwip");
    invalid["tun"]["outbound-interface"] = json!("t19-missing");
    let reply = setup(&core, home.path(), &invalid).await;
    assert_eq!(reply["result"], "", "{reply}");
    let failed = call(&core, "startListener", Value::Null).await;
    assert_eq!(failed["error"]["code"], "core_error", "{failed}");
    assert_bind_failure(&failed["error"]["message"]);
    assert_eq!(network_state(), baseline);

    for stack in ["lwip", "system"] {
        let working = profile(stack);
        let reply = setup(&core, home.path(), &working).await;
        assert_eq!(reply["result"], "", "{reply}");
        start(&core).await;

        assert_stack(stack);
        assert_eq!(routed_device(CAPTURED), TUN);
        assert_eq!(routed_device(REJECTED), TUN);
        assert_eq!(routed_device(EXCLUDED), UPLINK);
        tcp_echo(CAPTURED).await;
        udp_echo(CAPTURED).await;
        tcp_echo(EXCLUDED).await;
        udp_echo(EXCLUDED).await;
        assert_rejected().await;
        assert_dns_hijack().await;
        let active = network_state();
        assert!(active.tun_present);
        assert!(String::from_utf8_lossy(&active.resolver).contains(DNS_ADDRESS));
        assert_eq!(active.backup.as_deref(), Some(baseline.resolver.as_slice()));

        let config_path = home.path().join("config.yaml");
        let saved_config = fs::read(&config_path).unwrap();
        let failed = setup(&core, home.path(), &invalid).await;
        assert_bind_failure(&failed["result"]);
        assert_eq!(fs::read(&config_path).unwrap(), saved_config);
        assert_eq!(network_state(), active);
        assert_stack(stack);
        tcp_echo(CAPTURED).await;
        assert_dns_hijack().await;
        stop(&core).await;
        assert_eq!(network_state(), baseline);
        eprintln!("{stack}: rules, TCP, UDP, DNS, LAN exclusion and rollback verified");
    }

    let mut global = profile("system");
    let tun = global["tun"].as_object_mut().unwrap();
    tun.remove("route-address");
    tun.remove("route-exclude-address");
    tun.remove("outbound-interface");
    let reply = setup(&core, home.path(), &global).await;
    assert_eq!(reply["result"], "", "{reply}");
    start(&core).await;
    let policy_routes = ip(&["-4", "route", "show", "table", "1835364215"]);
    assert!(
        policy_routes
            .as_array()
            .unwrap()
            .iter()
            .any(|route| { route["dst"] == "default" && route["dev"] == TUN }),
        "{policy_routes}"
    );
    assert_eq!(routed_device(CAPTURED), TUN);
    tcp_echo(CAPTURED).await;
    udp_echo(CAPTURED).await;
    core.shutdown().await;
    assert_eq!(network_state(), baseline);
    eprintln!("global policy routes and DNS restored on Core shutdown");
}
