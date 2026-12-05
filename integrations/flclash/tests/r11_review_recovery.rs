use flclash::core::Core;
use serde_json::{json, Value};

async fn call(core: &Core, method: &str, arguments: Value) -> Value {
    let request =
        serde_json::to_vec(&json!({"id":"review","method":method,"arguments":arguments})).unwrap();
    serde_json::from_slice(&Box::pin(core.invoke(&request, core.next_sequence())).await).unwrap()
}

#[tokio::test]
async fn a_running_revision_is_recoverable_with_the_same_mode() {
    let home = tempfile::tempdir().unwrap();
    let core = Core::new();
    assert_eq!(
        call(&core, "initClash", json!({"home-dir":home.path()})).await["result"],
        true
    );
    for (revision, previous, yaml) in [
        ("1", None, "rules: ['MATCH,DIRECT']"),
        ("2", Some("1"), "mode: misspelled\nrules: ['MATCH,REJECT']"),
    ] {
        let build = call(
            &core,
            "buildProfile",
            json!({"rewrite":{"sources":[{"id":"1","yaml":yaml}]}}),
        )
        .await;
        let apply = call(
            &core,
            "setupConfig",
            json!({"rewrite":{
                "expected":previous,"revision":revision,"document":build["result"]["document"]
            }}),
        )
        .await;
        if previous.is_none() {
            assert_eq!(apply["result"]["runningRevision"], "1", "{apply}");
            continue;
        }
        let before = call(&core, "getConfigSnapshot", Value::Null).await;
        core.shutdown().await;
        let restarted = Core::new();
        assert_eq!(
            call(&restarted, "initClash", json!({"home-dir":home.path()})).await["result"],
            true
        );
        let recovery = call(
            &restarted,
            "setupConfig",
            json!({"rewrite":{"recover":true}}),
        )
        .await;
        let after = call(&restarted, "getConfigSnapshot", Value::Null).await;
        restarted.shutdown().await;
        assert!(
            apply.get("error").is_some() && before == after,
            "apply={apply} before={before} recovery={recovery} after={after}"
        );
    }
}

#[tokio::test]
async fn authenticated_controller_cannot_replace_revisioned_runtime_config() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{timeout, Duration};

    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reservation.local_addr().unwrap();
    let home = tempfile::tempdir().unwrap();
    let core = Core::new();
    assert_eq!(
        call(&core, "initClash", json!({"home-dir":home.path()})).await["result"],
        true
    );
    let yaml =
        format!("external-controller: {address}\nsecret: fixture-secret\nrules: ['MATCH,DIRECT']");
    let build = call(
        &core,
        "buildProfile",
        json!({"rewrite":{"sources":[{"id":"1","yaml":yaml}]}}),
    )
    .await;
    let apply = call(
        &core,
        "setupConfig",
        json!({"rewrite":{
            "expected":null,"revision":"1","document":build["result"]["document"]
        }}),
    )
    .await;
    assert_eq!(apply["result"]["runningRevision"], "1", "{apply}");
    drop(reservation);
    let started = call(&core, "startListener", Value::Null).await;
    assert_eq!(started["result"], true, "{started}");

    let path = home.path().join("config.yaml");
    let bytes = std::fs::read(&path).unwrap();
    for (method, route, auth, status) in [
        ("GET", "/configs", "", 401),
        (
            "GET",
            "/configs",
            "Authorization: Bearer fixture-secret\r\n",
            200,
        ),
        ("POST", "/api/config/save", "", 401),
        (
            "POST",
            "/api/config/save",
            "Authorization: Bearer fixture-secret\r\n",
            405,
        ),
        (
            "POST",
            "/rules",
            "Authorization: Bearer fixture-secret\r\n",
            405,
        ),
        (
            "POST",
            "/api/subscriptions",
            "Authorization: Bearer fixture-secret\r\n",
            405,
        ),
        (
            "PUT",
            "/api/proxy-groups/GLOBAL",
            "Authorization: Bearer fixture-secret\r\n",
            405,
        ),
    ] {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(format!("{method} {route} HTTP/1.1\r\nHost: {address}\r\n{auth}Connection: close\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
        let mut response = String::new();
        timeout(Duration::from_secs(3), stream.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(
        call(&core, "getConfigSnapshot", Value::Null).await["result"]["runningRevision"],
        "1"
    );
    assert_eq!(
        call(&core, "stopListener", Value::Null).await["result"],
        true
    );
    core.shutdown().await;
    let restarted = Core::new();
    assert_eq!(
        call(&restarted, "initClash", json!({"home-dir":home.path()})).await["result"],
        true
    );
    let recovered = call(
        &restarted,
        "setupConfig",
        json!({"rewrite":{"recover":true}}),
    )
    .await;
    assert_eq!(recovered["result"], true, "{recovered}");
    assert_eq!(
        call(&restarted, "getConfigSnapshot", Value::Null).await["result"]["runningRevision"],
        "1"
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    restarted.shutdown().await;
}
