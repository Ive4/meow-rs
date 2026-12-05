use flclash::{core::Core, ipc};
use meow_common::{ConnType, Metadata};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::{timeout, Duration};
use tokio_util::sync::CancellationToken;

async fn request(core: &Core, method: &str, arguments: Value) -> Value {
    let call = json!({"id":"fixture","method":method,"arguments":arguments});
    serde_json::from_slice(
        &core
            .invoke(&serde_json::to_vec(&call).unwrap(), core.next_sequence())
            .await,
    )
    .unwrap()
}

#[tokio::test]
async fn rewrite_build_rejects_app_route_groups_authored_in_a_profile() {
    let core = Core::new();
    let response = request(
        &core,
        "buildProfile",
        json!({"rewrite":{"sources":[{"id":"9","yaml":"
proxy-groups:
  - {name: app, type: app-route, proxies: [DIRECT]}
rules: ['MATCH,app']
"}]}}),
    )
    .await;
    assert_eq!(
        response["error"]["code"], "unsupported_config",
        "{response}"
    );
    assert_eq!(response["error"]["details"]["profileId"], "9");
    assert_eq!(
        response["error"]["details"]["path"],
        "proxy-groups.app-route"
    );
    core.shutdown().await;
}

#[tokio::test]
async fn rewrite_generated_app_route_activates_and_dials_with_the_pinned_fork() {
    let home = tempfile::tempdir().unwrap();
    let core = Core::new();
    assert_eq!(
        request(&core, "initClash", json!({"home-dir":home.path()})).await["result"],
        true
    );
    let preferred = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alternate = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = destination.local_addr().unwrap();
    let yaml = |port| {
        format!(
            "
mode: rule
dns: {{enable: false}}
proxies:
  - {{name: HK, type: http, server: 127.0.0.1, port: {port}}}
proxy-groups:
  - {{name: exit, type: select, proxies: [HK]}}
rules: ['MATCH,REJECT']
"
        )
    };
    let build = request(
        &core,
        "buildProfile",
        json!({"rewrite":{
            "sources":[
                {"id":"0007","yaml":yaml(alternate.local_addr().unwrap().port())},
                {"id":"7","yaml":yaml(preferred.local_addr().unwrap().port())}
            ],
            "test-url":format!("http://{address}/generate_204"),
            "application-routes":[{
                "name":"flclash-app-0","rule":"AND,((IN-TYPE,TUN),(PROCESS-NAME,browser.exe)),flclash-app-0",
                "sources":[{"id":"7","group":"exit","keyword":"HK"},{"id":"0007","group":"exit"}]
            },{
                "name":"unmatched","rule":"AND,((IN-TYPE,TUN),(PROCESS-NAME,other.exe)),unmatched",
                "sources":[{"id":"7","group":"missing"}]
            },{
                "name":"forced-direct","rule":"PROCESS-NAME,direct.exe,forced-direct",
                "builtin":"DIRECT","sources":[]
            }]
        }}),
    )
    .await;
    assert!(build.get("error").is_none(), "{build}");
    let document = &build["result"]["document"];
    let app = document["proxy-groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["name"] == "flclash-app-0")
        .unwrap();
    assert_eq!(
        app["app-route-source-ids"],
        json!({"flclash-7-exit":"7", "flclash-0007-exit":"0007"})
    );
    let setup = request(
        &core,
        "setupConfig",
        json!({"rewrite":{
            "expected":null,"revision":"1","document":document
        }}),
    )
    .await;
    assert!(setup.get("error").is_none(), "{setup}");
    let snapshot = request(&core, "getConfigSnapshot", Value::Null).await;
    let selected = snapshot["result"]["observation"]["selectedNodes"]
        .as_array()
        .unwrap();
    assert_eq!(selected.len(), 2, "{snapshot}");
    assert!(selected
        .iter()
        .all(|node| node["group"]["sourceId"] == "0007" || node["group"]["sourceId"] == "7"));

    let engine = core.active().unwrap();
    let tunnel = engine.state.tunnel.inner();
    let metadata = Metadata {
        conn_type: ConnType::Tun,
        process: "browser.exe".into(),
        dst_ip: Some(address.ip()),
        dst_port: address.port(),
        ..Default::default()
    };
    let target = tunnel.resolve_proxy(&metadata).await.unwrap();
    assert_eq!(target.adapter.name(), "flclash-app-0");
    let direct = Metadata {
        process: "direct.exe".into(),
        ..metadata.clone()
    };
    assert_eq!(
        tunnel.resolve_proxy(&direct).await.unwrap().adapter.name(),
        "DIRECT"
    );
    let fixture = async {
        loop {
            let (socket, _) = preferred.accept().await.unwrap();
            let mut accepted = BufReader::new(socket);
            let mut line = String::new();
            accepted.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("CONNECT {address} HTTP/1.1\r\n"));
            loop {
                line.clear();
                assert_ne!(accepted.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            accepted
                .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .await
                .unwrap();
            let marker = accepted.read_u8().await.unwrap();
            if marker == 42 {
                break;
            }
            assert_eq!(marker, b'G');
            accepted
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }
    };
    let dial = async {
        let mut conn = target.adapter.dial_tcp(&metadata).await.unwrap();
        conn.write_u8(42).await.unwrap();
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(fixture, dial)
    })
    .await
    .unwrap();

    let http = Metadata {
        conn_type: ConnType::Http,
        ..metadata.clone()
    };
    assert_eq!(
        tunnel.resolve_proxy(&http).await.unwrap().adapter.name(),
        "REJECT"
    );
    let unmatched = Metadata {
        process: "other.exe".into(),
        ..metadata
    };
    let no_match = tunnel.resolve_proxy(&unmatched).await.unwrap();
    assert_eq!(no_match.adapter.name(), "unmatched");
    let mut rejected = no_match.adapter.dial_tcp(&unmatched).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(1), rejected.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    core.shutdown().await;
}

#[tokio::test]
async fn revisioned_setup_round_trips_over_core_ipc() {
    let home = tempfile::tempdir().unwrap();
    let core = Core::new();
    let (mut client, server) = tokio::io::duplex(16_384);
    let cancel = CancellationToken::new();
    let server = tokio::spawn(ipc::serve(core.clone(), server, cancel.clone()));
    let mut calls = [
        ("initClash", json!({"home-dir":home.path()})),
        (
            "buildProfile",
            json!({"rewrite":{"sources":[{"id":"1","yaml":"rules: ['MATCH,REJECT']"}]}}),
        ),
        ("setupConfig", Value::Null),
        ("getConfigSnapshot", Value::Null),
    ];
    let mut document = Value::Null;
    for (index, (method, arguments)) in calls.iter_mut().enumerate() {
        let id = index.to_string();
        if *method == "setupConfig" {
            *arguments = json!({"rewrite":{"expected":null,"revision":"1","document":document}});
        }
        let call = json!({"id":id,"method":method,"arguments":arguments});
        ipc::write_frame(&mut client, &serde_json::to_vec(&call).unwrap())
            .await
            .unwrap();
        let bytes = ipc::read_frame(&mut client).await.unwrap();
        let response: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(response["id"], id, "{response}");
        assert!(response.get("error").is_none(), "{response}");
        if *method == "buildProfile" {
            document = response["result"]["document"].clone();
        } else if *method == "getConfigSnapshot" {
            assert_eq!(response["result"]["runningRevision"], "1", "{response}");
            assert_eq!(response["result"]["observation"]["status"], "ready");
        }
    }
    let route = request(&core, "watchRoute", json!(true)).await;
    assert_eq!(route["result"]["running"], false, "{route}");
    cancel.cancel();
    server.await.unwrap().unwrap();
    core.shutdown().await;
}
