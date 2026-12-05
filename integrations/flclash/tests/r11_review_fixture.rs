use flclash::core::Core;
use serde_json::{json, Value};
use std::{path::Path, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

async fn call(core: &Core, method: &str, arguments: Value) -> Value {
    let call =
        serde_json::to_vec(&json!({"id":"review","method":method,"arguments":arguments})).unwrap();
    serde_json::from_slice(&Box::pin(core.invoke(&call, core.next_sequence())).await).unwrap()
}

async fn initialized(home: &Path) -> Arc<Core> {
    let core = Core::new();
    assert_eq!(
        call(&core, "initClash", json!({"home-dir":home})).await["result"],
        true
    );
    core
}

async fn compile(core: &Core, sources: Value) -> Value {
    let reply = call(core, "buildProfile", json!({"rewrite":{"sources":sources}})).await;
    if let Some(path) = reply["file"].as_str() {
        let path = Path::new(path);
        assert_eq!(
            path.parent(),
            Some(core.home.read().join("responses").as_path())
        );
        return serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    }
    reply
}

async fn activate(core: &Core, before: Option<&str>, next: &str, reply: &Value) -> Value {
    assert!(
        reply.get("error").is_none(),
        "compile error: {:?}",
        reply["error"]
    );
    call(
        core,
        "setupConfig",
        json!({"rewrite":{
            "expected":before,"revision":next,"document":reply["result"]["document"]
        }}),
    )
    .await
}

async fn original(core: &Core) {
    let reply = compile(core, json!([{"id":"1","yaml":"rules: [\"MATCH,DIRECT\"]"}])).await;
    assert_eq!(
        activate(core, None, "1", &reply).await["result"]["runningRevision"],
        "1"
    );
}

async fn peer(
    body: &'static str,
    required_user_agent: Option<&'static str>,
) -> (std::net::SocketAddr, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                match socket.read_u8().await {
                    Ok(byte) => request.push(byte),
                    Err(_) => break,
                }
            }
            let status = if required_user_agent.is_none_or(|ua| {
                String::from_utf8_lossy(&request).lines().any(|line| {
                    line.split_once(':').is_some_and(|(name, val)| {
                        name.eq_ignore_ascii_case("user-agent") && val.trim() == ua
                    })
                })
            }) {
                "200 OK"
            } else {
                "403 Forbidden"
            };
            let reply = format!(
                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(reply.as_bytes()).await;
        }
    });
    (address, handle)
}

#[tokio::test]
async fn rule_provider_preflight_matches_declared_format() {
    let (address, peer) = peer("example.test\n", None).await;
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    original(&core).await;
    let prior = std::fs::read(home.path().join("config.yaml")).unwrap();
    let yaml = format!("rule-providers:\n  feed: {{type: http, behavior: domain, format: yaml, interval: 3600, url: 'http://{address}/feed'}}\nrules: ['RULE-SET,feed,REJECT', 'MATCH,DIRECT']");
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let reply = activate(&core, Some("1"), "2", &compiled).await;
    let after = call(&core, "getConfigSnapshot", Value::Null).await;
    let providers = call(&core, "getExternalProviders", Value::Null).await;
    let bytes_match = std::fs::read(home.path().join("config.yaml")).unwrap() == prior;
    core.shutdown().await;
    peer.abort();
    assert!(
        reply.get("error").is_some() && bytes_match,
        "reply={reply} snapshot={after} providerCount={} runtime_preserved={bytes_match}",
        providers["result"][0]["count"]
    );
}

#[tokio::test]
async fn provider_preflight_uses_effective_global_user_agent() {
    let body = "proxies: [{name: remote, type: socks5, server: 127.0.0.1, port: 1080}]\n";
    let (address, peer) = peer(body, Some("Review-Provider-Agent")).await;
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let yaml = format!("global-ua: Review-Provider-Agent\nproxy-providers:\n  feed: {{type: http, url: 'http://{address}/feed'}}\nrules: ['MATCH,DIRECT']");
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let reply = activate(&core, None, "1", &compiled).await;
    core.shutdown().await;
    peer.abort();
    assert_eq!(reply["result"]["runningRevision"], "1", "{reply}");
}

#[tokio::test]
async fn broken_group_is_excluded_from_partial_fusion() {
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let good = "rules: ['MATCH,DIRECT']";
    let bad =
        "proxy-groups: [{name: exit, type: select, proxies: [missing]}]\nrules: ['MATCH,exit']";
    let compiled = compile(&core, json!([{"id":"1","yaml":good},{"id":"2","yaml":bad}])).await;
    let reply = activate(&core, None, "1", &compiled).await;
    let active = &compiled["result"]["activeSourceIds"];
    core.shutdown().await;
    assert!(
        reply.get("error").is_none() && active == &json!(["1"]),
        "active={active} reply={reply}"
    );
}

#[tokio::test]
async fn invalid_listener_is_rejected_at_activation() {
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let yaml = "listeners: [{name: local, type: http, listen: 127.0.0.1, port: invalid}]\nrules: ['MATCH,DIRECT']";
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let reply = activate(&core, None, "1", &compiled).await;
    let started = call(&core, "startListener", Value::Null).await;
    let after = call(&core, "getConfigSnapshot", Value::Null).await;
    core.shutdown().await;
    assert!(
        reply.get("error").is_some(),
        "activate={reply} start={started} snapshot={after}"
    );
}

#[tokio::test]
async fn a_successful_large_runtime_remains_reloadable() {
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let yaml = format!(
        "rules: ['MATCH,DIRECT']\nx-review-user-notes: {}",
        "a".repeat(1_600_000)
    );
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let first = activate(&core, None, "1", &compiled).await;
    assert_eq!(first["result"]["runningRevision"], "1", "initial: {first}");
    let prior = std::fs::read(home.path().join("config.yaml")).unwrap();
    let mut changed = compiled;
    changed["result"]["document"]["ipv6"] = json!(false);
    let reply = activate(&core, Some("1"), "2", &changed).await;
    let after = call(&core, "getConfigSnapshot", Value::Null).await;
    let bytes_match = std::fs::read(home.path().join("config.yaml")).unwrap() == prior;
    core.shutdown().await;
    assert_eq!(
        reply["result"]["runningRevision"],
        "2",
        "update={reply} snapshot={after} runtime_file_bytes={}; file_unchanged={bytes_match}",
        prior.len()
    );
}
