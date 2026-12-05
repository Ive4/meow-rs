use flclash::{core::Core, profile::MAX_PROFILE_BYTES};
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

#[cfg(windows)]
#[tokio::test]
async fn failed_replacement_restores_implicit_rule_mode() {
    use std::os::windows::fs::OpenOptionsExt;

    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    original(&core).await;
    let before = call(&core, "getConfigSnapshot", Value::Null).await;
    let path = home.path().join("config.yaml");
    let bytes = std::fs::read(&path).unwrap();
    let guard = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(3)
        .open(&path)
        .unwrap();
    let compiled = compile(
        &core,
        json!([{"id":"1","yaml":"mode: direct\nrules: ['MATCH,REJECT']"}]),
    )
    .await;
    let reply = activate(&core, Some("1"), "2", &compiled).await;
    let after = call(&core, "getConfigSnapshot", Value::Null).await;
    let unchanged = std::fs::read(&path).unwrap() == bytes;
    drop(guard);
    core.shutdown().await;
    assert!(
        reply.get("error").is_some() && unchanged && before == after,
        "before={before} rejected={reply} after={after} file_unchanged={unchanged}"
    );
}

#[tokio::test]
async fn updated_file_provider_payload_is_part_of_the_accepted_revision() {
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let path = home.path().join("nodes.yaml");
    let payload = |name| {
        format!("proxies: [{{name: {name}, type: socks5, server: 127.0.0.1, port: 1080}}]\n")
    };
    let group_name = "flclash-1-exit";
    let yaml = "proxy-providers: {nodes: {type: file, path: nodes.yaml}}\nproxy-groups: [{name: exit, type: select, use: [nodes]}]\nrules: ['MATCH,exit']";
    std::fs::write(&path, payload("old")).unwrap();
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    assert_eq!(
        activate(&core, None, "1", &compiled).await["result"]["runningRevision"],
        "1"
    );
    let before = call(&core, "getProxies", Value::Null).await;
    std::fs::write(&path, payload("new")).unwrap();
    let reply = activate(&core, Some("1"), "2", &compiled).await;
    let after = call(&core, "getProxies", Value::Null).await;
    core.shutdown().await;
    assert_eq!(
        before["result"]["proxies"][group_name]["all"],
        json!(["flclash-1-old"])
    );
    assert_eq!(
        after["result"]["proxies"][group_name]["all"],
        json!(["flclash-1-new"]),
        "apply={reply}"
    );
}

#[tokio::test]
async fn first_activation_can_fetch_via_a_candidate_group() {
    let payload = "proxies: [{name: external, type: socks5, server: 127.0.0.1, port: 1080}]\n";
    let (address, peer) = peer(payload, None).await;
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let yaml = format!(
        "proxy-providers: {{feed: {{type: http, proxy: fetch, url: 'http://{address}/feed'}}}}\nproxy-groups: [{{name: fetch, type: select, proxies: [DIRECT]}}]\nrules: ['MATCH,DIRECT']"
    );
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let reply = activate(&core, None, "1", &compiled).await;
    core.shutdown().await;
    peer.abort();
    assert_eq!(reply["result"]["runningRevision"], "1", "{reply}");
}

#[tokio::test]
async fn failed_candidate_discards_new_provider_cache() {
    let payload = "proxies: [{name: external, type: socks5, server: 127.0.0.1, port: 1080}]\n";
    let (address, peer) = peer(payload, None).await;
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    original(&core).await;
    let good = format!(
        "proxy-providers: {{feed: {{type: http, url: 'http://{address}/feed'}}}}\nrules: ['MATCH,DIRECT']"
    );
    let missing = "proxy-providers: {missing: {type: file, path: missing.yaml}}";
    let compiled = compile(
        &core,
        json!([{"id":"2","yaml":good},{"id":"3","yaml":missing}]),
    )
    .await;
    let cache = compiled["result"]["document"]["proxy-providers"]["flclash-2-feed"]["path"]
        .as_str()
        .unwrap();
    let reply = activate(&core, Some("1"), "2", &compiled).await;
    let leftover = home.path().join(cache).exists();
    core.shutdown().await;
    peer.abort();
    assert!(
        reply.get("error").is_some() && !leftover,
        "reply={reply} candidate_cache_exists={leftover}"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn failed_file_provider_apply_recovers_the_original_payload() {
    use std::os::windows::fs::OpenOptionsExt;

    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let input = home.path().join("nodes.yaml");
    let config = home.path().join("config.yaml");
    let payload = |name| {
        format!("proxies: [{{name: {name}, type: socks5, server: 127.0.0.1, port: 1080}}]\n")
    };
    let yaml = "proxy-providers: {nodes: {type: file, path: nodes.yaml}}\nproxy-groups: [{name: exit, type: select, use: [nodes]}]\nrules: ['MATCH,exit']";
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    std::fs::write(&input, payload("original")).unwrap();
    assert_eq!(
        activate(&core, None, "1", &compiled).await["result"]["runningRevision"],
        "1"
    );
    let before = std::fs::read(&config).unwrap();
    std::fs::write(&input, payload("draft")).unwrap();
    let guard = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(3)
        .open(&config)
        .unwrap();
    let rejected = activate(&core, Some("1"), "2", &compiled).await;
    assert!(rejected.get("error").is_some(), "{rejected}");
    assert_eq!(std::fs::read(&config).unwrap(), before);
    let running = call(&core, "getProxies", Value::Null).await;
    assert_eq!(
        running["result"]["proxies"]["flclash-1-exit"]["all"],
        json!(["flclash-1-original"])
    );
    let cache_files = std::fs::read_dir(home.path().join("providers/rewrite"))
        .unwrap()
        .count();
    assert_eq!(cache_files, 1);
    drop(guard);
    core.shutdown().await;

    let restarted = initialized(home.path()).await;
    let recovered = call(
        &restarted,
        "setupConfig",
        json!({"rewrite":{"recover":true}}),
    )
    .await;
    assert_eq!(recovered["result"], true, "{recovered}");
    let running = call(&restarted, "getProxies", Value::Null).await;
    assert_eq!(
        running["result"]["proxies"]["flclash-1-exit"]["all"],
        json!(["flclash-1-original"])
    );
    assert_eq!(*std::fs::read_to_string(&input).unwrap(), payload("draft"));
    restarted.shutdown().await;
}

#[tokio::test]
async fn remote_provider_payload_is_loaded_when_reload_returns() {
    let (address, server) = peer(
        "proxies: [{name: installed, type: socks5, server: 127.0.0.1, port: 1080}]\n",
        None,
    )
    .await;
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    original(&core).await;
    let yaml = format!(
        "proxy-providers: {{feed: {{type: http, url: 'http://{address}/feed'}}}}\nproxy-groups: [{{name: exit, type: select, use: [feed]}}]\nrules: ['MATCH,exit']"
    );
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let reply = activate(&core, Some("1"), "2", &compiled).await;
    assert_eq!(reply["result"]["runningRevision"], "2", "{reply}");
    let running = call(&core, "getProxies", Value::Null).await;
    assert_eq!(
        running["result"]["proxies"]["flclash-1-exit"]["all"],
        json!(["flclash-1-installed"])
    );
    core.shutdown().await;
    server.abort();
}

fn encrypted(identity: &age::x25519::Identity, text: &str) -> Vec<u8> {
    use std::io::Write;

    let recipient = identity.to_public();
    let engine =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .unwrap();
    let mut writer = engine.wrap_output(Vec::new()).unwrap();
    writer.write_all(text.as_bytes()).unwrap();
    writer.finish().unwrap()
}

#[tokio::test]
async fn age_provider_opens_file_and_http_and_reuses_ciphertext_after_failed_refresh() {
    use age::secrecy::ExposeSecret;

    let room = tempfile::tempdir().unwrap();
    let identity = age::x25519::Identity::generate();
    let secret = identity.to_string();
    let wrong = age::x25519::Identity::generate();
    let payload = "proxies: [{name: protected-proxy, type: http, server: 127.0.0.1, port: 1}]";
    let original = encrypted(&identity, payload);
    let encrypted_file = "fixture-proxy.age";
    std::fs::write(room.path().join(encrypted_file), &original).unwrap();
    let current = Arc::new(std::sync::Mutex::new(original.clone()));
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let served = Arc::clone(&current);
    let handler = tokio::spawn(async move {
        while let Ok((mut socket, _)) = server.accept().await {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                match socket.read_u8().await {
                    Ok(byte) => request.push(byte),
                    Err(_) => break,
                }
            }
            let body = served.lock().unwrap().clone();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            if socket.write_all(header.as_bytes()).await.is_ok() {
                let _ = socket.write_all(&body).await;
            }
        }
    });
    let profile = json!({
        "proxy-providers": {
            "age-file": {"type":"file", "path":encrypted_file, "age-secret-key":secret.expose_secret()},
            "age-http": {"type":"http", "url":format!("http://{address}/feed"), "interval":3600, "age-secret-key":secret.expose_secret()},
        },
        "rules": ["MATCH,DIRECT"],
    });
    for round in 0..2 {
        let core = Core::new_ephemeral_rewrite();
        assert_eq!(
            call(&core, "initClash", json!({"home-dir":room.path()})).await["result"]
                ["runtime-storage"],
            "memory"
        );
        let compiled = compile(&core, json!([{"id":"1","yaml":profile.to_string()}])).await;
        let document = &compiled["result"]["document"];
        let providers = document["proxy-providers"].as_object().unwrap();
        let name = providers
            .keys()
            .find(|key| key.ends_with("age-http"))
            .unwrap();
        let path = room.path().join(providers[name]["path"].as_str().unwrap());
        assert_eq!(
            activate(&core, None, "1", &compiled).await["result"]["runningRevision"],
            "1"
        );
        let all = call(&core, "getExternalProviders", Value::Null).await;
        assert_eq!(all["result"].as_array().unwrap().len(), 2);
        assert!(all["result"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["count"] == 1));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(!room.path().join("config.yaml").exists());
        if round == 0 {
            *current.lock().unwrap() = encrypted(&wrong, payload);
            let result = call(&core, "updateExternalProvider", json!(name)).await;
            assert_eq!(result["error"]["code"], "provider_update_error");
            assert!(!result.to_string().contains(secret.expose_secret()));
            assert_eq!(std::fs::read(&path).unwrap(), original);
            let retained = call(&core, "getExternalProvider", json!(name)).await;
            assert_eq!(retained["result"]["count"], 1);
            handler.abort();
        }
        core.shutdown().await;
    }
    assert_eq!(
        std::fs::read(room.path().join(encrypted_file)).unwrap(),
        original
    );
}

#[tokio::test]
async fn recovery_accepts_http_rule_cache_above_the_profile_limit() {
    let (address, server) = peer("example.test\n#", None).await;
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let yaml = format!(
        "rule-providers: {{feed: {{type: http, behavior: domain, format: text, url: 'http://{address}/feed', interval: 3600}}}}\nrules: ['RULE-SET,feed,REJECT', 'MATCH,DIRECT']"
    );
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let cache_path = home.path().join(
        compiled["result"]["document"]["rule-providers"]["flclash-1-feed"]["path"]
            .as_str()
            .unwrap(),
    );
    let applied = activate(&core, None, "1", &compiled).await;
    core.shutdown().await;
    server.abort();
    assert_eq!(applied["result"]["runningRevision"], "1", "{applied}");
    let _ = server.await;

    let runtime_path = home.path().join("config.yaml");
    let runtime = std::fs::read(&runtime_path).unwrap();
    let cache = std::fs::OpenOptions::new()
        .write(true)
        .open(cache_path)
        .unwrap();
    // The zero-filled tail extends the final text comment.
    cache.set_len(MAX_PROFILE_BYTES + 1).unwrap();
    let reopened = initialized(home.path()).await;
    let recover = json!({"rewrite":{"recover":true}});
    let recovered = call(&reopened, "setupConfig", recover.clone()).await;
    let snapshot = call(&reopened, "getConfigSnapshot", Value::Null).await;
    reopened.shutdown().await;
    assert_eq!(recovered["result"], true, "{recovered}");
    assert_eq!(snapshot["result"]["runningRevision"], "1", "{snapshot}");

    let oversized = 256 * 1024 * 1024 + 1;
    cache.set_len(oversized).unwrap();
    let reopened = initialized(home.path()).await;
    let rejected = call(&reopened, "setupConfig", recover).await;
    reopened.shutdown().await;
    assert_eq!(
        rejected["error"]["code"], "provider_update_error",
        "{rejected}"
    );
    assert_eq!(
        rejected["error"]["details"]["providerName"],
        "flclash-1-feed"
    );
    assert_eq!(
        rejected["error"]["message"],
        "HTTP provider cache exceeds 256 MiB"
    );
    assert_eq!(cache.metadata().unwrap().len(), oversized);
    assert_eq!(std::fs::read(&runtime_path).unwrap(), runtime);
}

#[cfg(windows)]
#[tokio::test]
async fn rejected_http_provider_revision_leaves_no_candidate_cache() {
    use std::os::windows::fs::OpenOptionsExt;

    let (address, server) = peer(
        "proxies: [{name: candidate, type: socks5, server: 127.0.0.1, port: 1080}]\n",
        None,
    )
    .await;
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    original(&core).await;
    let config = home.path().join("config.yaml");
    let old = std::fs::read(&config).unwrap();
    let guard = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(3)
        .open(&config)
        .unwrap();
    let yaml = format!(
        "proxy-providers: {{feed: {{type: http, url: 'http://{address}/feed', interval: 3600}}}}\nrules: ['MATCH,REJECT']"
    );
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let rejected = activate(&core, Some("1"), "2", &compiled).await;
    assert!(
        rejected["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("Commit")),
        "{rejected}"
    );
    assert_eq!(std::fs::read(&config).unwrap(), old);
    assert_eq!(
        std::fs::read_dir(home.path().join("providers/rewrite"))
            .unwrap()
            .count(),
        0
    );
    drop(guard);
    core.shutdown().await;
    server.abort();
}

#[tokio::test]
async fn malformed_managed_http_cache_can_be_rebuilt() {
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let (address, task) = peer("proxies: [{name: fresh, type: direct}]\n", Some("review")).await;
    let yaml = format!(
        "global-ua: review\nproxy-providers: {{feed: {{type: http, url: 'http://{address}/feed', interval: 3600}}}}\nrules: ['MATCH,DIRECT']"
    );
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let path = home.path().join(
        compiled["result"]["document"]["proxy-providers"]["flclash-1-feed"]["path"]
            .as_str()
            .unwrap(),
    );
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"proxies: [").unwrap();

    let reply = activate(&core, None, "1", &compiled).await;
    assert_eq!(reply["result"]["runningRevision"], "1", "{reply}");
    let provider = call(&core, "getExternalProvider", json!("flclash-1-feed")).await;
    let committed_path = Path::new(provider["result"]["path"].as_str().unwrap());
    assert_ne!(committed_path, path);
    assert_eq!(std::fs::read(&path).unwrap(), b"proxies: [");
    let persisted = std::fs::read(committed_path).unwrap();
    core.shutdown().await;
    task.abort();
    assert_eq!(persisted, b"proxies: [{name: fresh, type: direct}]\n");
    let core = initialized(home.path()).await;
    let recovered = call(&core, "setupConfig", json!({"rewrite":{"recover":true}})).await;
    assert_eq!(recovered["result"], true, "{recovered}");
    let provider = call(&core, "getExternalProvider", json!("flclash-1-feed")).await;
    assert_eq!(provider["result"]["path"], json!(committed_path));
    core.shutdown().await;
}

#[tokio::test]
async fn malformed_managed_http_rule_cache_can_be_rebuilt() {
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let payload = "payload: [fresh.example]";
    let (address, task) = peer(payload, None).await;
    let yaml = format!(
        "rule-providers: {{feed: {{type: http, behavior: domain, url: 'http://{address}/feed', interval: 3600}}}}\nrules: ['RULE-SET,feed,REJECT', 'MATCH,DIRECT']"
    );
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let path = home.path().join(
        compiled["result"]["document"]["rule-providers"]["flclash-1-feed"]["path"]
            .as_str()
            .unwrap(),
    );
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"payload: [").unwrap();

    let reply = activate(&core, None, "1", &compiled).await;
    assert_eq!(reply["result"]["runningRevision"], "1", "{reply}");
    let provider = call(&core, "getExternalProvider", json!("flclash-1-feed")).await;
    assert_eq!(provider["result"]["count"], 1, "{provider}");
    let active = Path::new(provider["result"]["path"].as_str().unwrap());
    assert_ne!(active, path);
    assert_eq!(std::fs::read_to_string(active).unwrap(), payload);
    assert_eq!(std::fs::read(&path).unwrap(), b"payload: [");
    core.shutdown().await;
    task.abort();
}

#[tokio::test]
async fn provider_read_path_matches_the_committed_payload() {
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let source = home.path().join("nodes.yaml");
    let before = "proxies: [{name: original, type: socks5, server: 127.0.0.1, port: 1080}]\n";
    std::fs::write(&source, before).unwrap();
    let compiled = compile(&core, json!([{"id":"1","yaml":"proxy-providers: {feed: {type: file, path: nodes.yaml}}\nrules: ['MATCH,DIRECT']"}])).await;
    assert_eq!(
        activate(&core, None, "1", &compiled).await["result"]["runningRevision"],
        "1"
    );
    std::fs::write(
        &source,
        "proxies: [{name: original, type: socks5, server: 127.0.0.1, port: 1081}]\n",
    )
    .unwrap();
    let provider = call(&core, "getExternalProvider", json!("flclash-1-feed")).await;
    let reported_path = provider["result"]["path"].as_str().unwrap();
    let reported_payload = std::fs::read_to_string(reported_path).unwrap();
    let definition = call(&core, "getProxyDefinition", json!("flclash-1-original")).await;
    core.shutdown().await;
    assert_eq!(provider["result"]["count"], 1, "{provider}");
    assert_eq!(reported_payload, before, "{provider}");
    assert_eq!(definition["result"]["name"], "flclash-1-original");
    assert_eq!(definition["result"]["port"], 1080);
}

async fn connect_peer(node: &'static str, hops: usize) -> (std::net::SocketAddr, JoinHandle<()>) {
    use tokio::net::{TcpListener, TcpStream};
    async fn headers(socket: &mut TcpStream) -> Option<String> {
        let mut data = Vec::new();
        while !data.ends_with(b"\r\n\r\n") && data.len() < 8192 {
            data.push(socket.read_u8().await.ok()?);
        }
        String::from_utf8(data).ok()
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        'connections: while let Ok((mut socket, _)) = listener.accept().await {
            for _ in 0..hops {
                if !headers(&mut socket)
                    .await
                    .is_some_and(|h| h.starts_with("CONNECT "))
                {
                    continue 'connections;
                }
                if socket
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    continue 'connections;
                }
            }
            if !headers(&mut socket)
                .await
                .is_some_and(|h| h.starts_with("GET "))
            {
                continue;
            }
            let body = format!(
                "proxies: [{{name: {node}, type: socks5, server: 127.0.0.1, port: 1080}}]\n"
            );
            let response = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });
    (address, task)
}

#[tokio::test]
async fn a_changed_file_backed_download_route_does_not_reuse_its_old_egress_cache() {
    use tokio::time::{timeout, Duration};
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let (first, first_task) = connect_peer("through-a", 1).await;
    let (second, second_task) = connect_peer("through-b", 1).await;
    let route_file = home.path().join("hop.yaml");
    let write_hop = |port| {
        std::fs::write(
            &route_file,
            format!("proxies: [{{name: hop, type: http, server: 127.0.0.1, port: {port}}}]\n"),
        )
        .unwrap();
    };
    write_hop(first.port());
    let yaml = "proxy-providers:\n  hops: {type: file, path: hop.yaml}\n  feed: {type: http, proxy: front, interval: 3600, url: 'http://127.0.0.1:1/feed'}\nproxy-groups:\n  - {name: front, type: select, use: [hops]}\n  - {name: exit, type: select, use: [feed]}\nrules: ['MATCH,exit']";
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let starting = timeout(
        Duration::from_secs(7),
        activate(&core, None, "1", &compiled),
    )
    .await
    .unwrap();
    assert_eq!(starting["result"]["runningRevision"], "1", "{starting}");
    let before = call(&core, "getProxies", Value::Null).await;

    write_hop(second.port());
    let second = timeout(
        Duration::from_secs(7),
        activate(&core, Some("1"), "2", &compiled),
    )
    .await
    .unwrap();
    assert_eq!(second["result"]["runningRevision"], "2", "{second}");
    let after = call(&core, "getProxies", Value::Null).await;
    let active = call(&core, "getExternalProvider", json!("flclash-1-feed")).await;

    write_hop(first.port());
    let mut mode = compiled["result"]["document"].clone();
    mode["mode"] = json!("global");
    let change = call(
        &core,
        "updateConfig",
        json!({"rewrite":{"expected":"2","revision":"3","document":mode}}),
    )
    .await;
    assert_eq!(change["result"]["effect"], "liveUpdate", "{change}");
    let after_mode = call(&core, "getExternalProvider", json!("flclash-1-feed")).await;
    assert_eq!(after_mode["result"]["path"], active["result"]["path"]);
    first_task.abort();
    second_task.abort();
    core.shutdown().await;

    let core = initialized(home.path()).await;
    let recovered = call(&core, "setupConfig", json!({"rewrite":{"recover":true}})).await;
    assert_eq!(recovered["result"], true, "{recovered}");
    let after_recovery = call(&core, "getProxies", Value::Null).await;
    core.shutdown().await;

    let exit = |report: &Value| report["result"]["proxies"]["flclash-1-exit"]["all"].clone();
    assert_eq!(
        exit(&before),
        json!(["flclash-1-through-a"]),
        "before={before}"
    );
    assert_eq!(
        exit(&after),
        json!(["flclash-1-through-b"]),
        "after={after}"
    );
    assert_eq!(exit(&after_recovery), json!(["flclash-1-through-b"]));
}

#[tokio::test]
async fn a_file_provider_nodes_dialer_uses_the_current_front_provider_payload() {
    check_provider_node_dialer(FileDialerCase::Plain).await;
}

#[tokio::test]
async fn an_encrypted_file_provider_nodes_dialer_uses_the_current_front_provider_payload() {
    check_provider_node_dialer(FileDialerCase::Age).await;
}

#[tokio::test]
async fn an_empty_override_keeps_the_cleared_node_dialer_out_of_the_cache_identity() {
    check_provider_node_dialer(FileDialerCase::OverrideClears).await;
}

enum FileDialerCase {
    Plain,
    Age,
    OverrideClears,
}

async fn check_provider_node_dialer(case: FileDialerCase) {
    use age::secrecy::ExposeSecret;
    use tokio::time::{timeout, Duration};

    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    let cleared = matches!(case, FileDialerCase::OverrideClears);
    let (first, first_task) = connect_peer("through-a", if cleared { 1 } else { 2 }).await;
    let (second, second_task) = connect_peer("through-b", 2).await;
    let write_front = |port| {
        std::fs::write(
            home.path().join("front.yaml"),
            format!(
                "proxies: [{{name: front-hop, type: http, server: 127.0.0.1, port: {port}}}]\n"
            ),
        )
        .unwrap();
    };
    let middle_port = if cleared { first.port() } else { 1 };
    let payload = format!(
        "proxies: [{{name: middle-hop, type: http, server: 127.0.0.1, port: {middle_port}, dialer-proxy: front}}]\n"
    );
    let mut middle = json!({"type":"file","path":"middle.yaml"});
    let bytes = match case {
        FileDialerCase::Plain => payload.into_bytes(),
        FileDialerCase::Age => {
            let identity = age::x25519::Identity::generate();
            middle["age-secret-key"] = json!(identity.to_string().expose_secret());
            encrypted(&identity, &payload)
        }
        FileDialerCase::OverrideClears => {
            middle["override"] = json!({"dialer-proxy":""});
            payload.into_bytes()
        }
    };
    std::fs::write(home.path().join("middle.yaml"), bytes).unwrap();
    write_front(first.port());
    let yaml = format!(
        r#"
proxy-providers:
  front-file: {{type: file, path: front.yaml}}
  middle-file: {middle}
  feed: {{type: http, proxy: middle, interval: 3600, url: 'http://127.0.0.1:1/feed'}}
proxy-groups:
  - {{name: front, type: select, use: [front-file]}}
  - {{name: middle, type: select, use: [middle-file]}}
  - {{name: exit, type: select, use: [feed]}}
rules: ['MATCH,exit']
"#
    );
    let compiled = compile(&core, json!([{"id":"1","yaml":yaml}])).await;
    let second_node = if cleared {
        "flclash-1-through-a"
    } else {
        "flclash-1-through-b"
    };
    for (previous, next, node) in [
        (None, "1", "flclash-1-through-a"),
        (Some("1"), "2", second_node),
    ] {
        let activation = timeout(
            Duration::from_secs(7),
            activate(&core, previous, next, &compiled),
        )
        .await
        .unwrap();
        assert_eq!(
            activation["result"]["runningRevision"], next,
            "{activation}"
        );
        let report = call(&core, "getProxies", Value::Null).await;
        assert_eq!(
            report["result"]["proxies"]["flclash-1-exit"]["all"],
            json!([node]),
            "{report}"
        );
        if next == "1" {
            write_front(second.port());
            if cleared {
                first_task.abort();
            }
        }
    }
    first_task.abort();
    second_task.abort();
    core.shutdown().await;
}

#[tokio::test]
async fn provider_cache_reclaims_only_superseded_snapshots_after_cold_activation() {
    let home = tempfile::tempdir().unwrap();
    let source = home.path().join("nodes.yaml");
    let nodes =
        |name| format!("proxies: [{{name: {name}, type: socks5, server: 127.0.0.1, port: 1080}}]");
    let (first_peer, first_server) = peer(
        "proxies: [{name: alpha, type: socks5, server: 127.0.0.1, port: 1081}]",
        None,
    )
    .await;
    let (second_peer, second_server) = peer(
        "proxies: [{name: beta, type: socks5, server: 127.0.0.1, port: 1082}]",
        None,
    )
    .await;
    let profile = |address| {
        json!({
            "proxy-providers":{
                "nodes":{"type":"file","path":"nodes.yaml"},
                "feed":{"type":"http","url":format!("http://{address}/feed"),"interval":3600},
            },
            "rules":["MATCH,DIRECT"],
        })
    };
    let init = json!({"home-dir":home.path()});
    let core = Core::new_ephemeral_rewrite();
    assert_eq!(
        call(&core, "initClash", init.clone()).await["result"]["runtime-storage"],
        "memory"
    );
    std::fs::write(&source, nodes("dormant")).unwrap();
    let dormant = compile(
        &core,
        json!([{"id":"2","yaml":profile(first_peer).to_string()}]),
    )
    .await;
    assert_eq!(
        activate(&core, None, "1", &dormant).await["result"]["runningRevision"],
        "1"
    );
    let dormant_path = Path::new(
        call(&core, "getExternalProvider", json!("flclash-2-nodes")).await["result"]["path"]
            .as_str()
            .unwrap(),
    )
    .to_path_buf();

    let older = compile(
        &core,
        json!([{"id":"1","yaml":profile(first_peer).to_string()}]),
    )
    .await;
    std::fs::write(&source, nodes("older")).unwrap();
    let applied = activate(&core, Some("1"), "2", &older).await;
    assert_eq!(applied["result"]["runningRevision"], "2", "{applied}");
    let old_file = Path::new(
        call(&core, "getExternalProvider", json!("flclash-1-nodes")).await["result"]["path"]
            .as_str()
            .unwrap(),
    )
    .to_path_buf();
    let old_http = Path::new(
        call(&core, "getExternalProvider", json!("flclash-1-feed")).await["result"]["path"]
            .as_str()
            .unwrap(),
    )
    .to_path_buf();
    let foreign = home
        .path()
        .join("providers/rewrite")
        .join(format!("{}.yaml", "a".repeat(64)));
    std::fs::write(&foreign, "foreign").unwrap();

    std::fs::write(&source, nodes("newer")).unwrap();
    let newer = compile(
        &core,
        json!([{"id":"1","yaml":profile(second_peer).to_string()}]),
    )
    .await;
    let result = call(&core, "setupConfig", json!({"rewrite":{
        "expected":"2","revision":"3","retainPrevious":true,"document":newer["result"]["document"],
    }})).await;
    assert_eq!(result["result"]["runningRevision"], "3", "{result}");
    assert!(old_file.is_file() && old_http.is_file());
    let before_exit = call(&core, "rollbackRewriteActivation", json!({"revision":"3"})).await;
    assert_eq!(before_exit["result"], true, "{before_exit}");
    assert_eq!(
        call(&core, "getExternalProvider", json!("flclash-1-nodes")).await["result"]["path"],
        old_file.to_string_lossy().as_ref()
    );
    assert_eq!(
        activate(&core, Some("2"), "4", &newer).await["result"]["runningRevision"],
        "4"
    );

    let concurrent = Core::new_ephemeral_rewrite();
    let collision = call(&concurrent, "initClash", init.clone()).await;
    assert_eq!(
        collision["error"]["code"], "version_conflict",
        "{collision}"
    );
    assert!(old_file.is_file() && old_http.is_file());
    core.shutdown().await;
    drop(core);

    first_server.abort();
    second_server.abort();
    let _ = first_server.await;
    let _ = second_server.await;
    let reopened = Core::new_ephemeral_rewrite();
    assert_eq!(
        call(&reopened, "initClash", init).await["result"]["runtime-storage"],
        "memory"
    );
    assert!(old_file.is_file() && old_http.is_file());
    std::fs::remove_file(&source).unwrap();
    let failed = activate(&reopened, None, "4", &newer).await;
    assert!(failed["error"].is_object(), "{failed}");
    assert!(old_file.is_file() && old_http.is_file());

    std::fs::write(&source, nodes("newer")).unwrap();
    let resumed = activate(&reopened, None, "4", &newer).await;
    assert_eq!(resumed["result"]["runningRevision"], "4", "{resumed}");
    let current = call(&reopened, "getExternalProviders", Value::Null).await;
    for row in current["result"].as_array().unwrap() {
        assert!(Path::new(row["path"].as_str().unwrap()).is_file(), "{row}");
    }
    assert!(
        !old_file.exists() && !old_http.exists(),
        "superseded cache remained"
    );
    assert!(!home.path().join("config.yaml").exists());
    assert!(dormant_path.is_file());
    assert_eq!(std::fs::read_to_string(foreign).unwrap(), "foreign");
    assert_eq!(std::fs::read_to_string(source).unwrap(), nodes("newer"));
    reopened.shutdown().await;
}
