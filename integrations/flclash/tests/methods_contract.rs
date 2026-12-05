use flclash::{core::Core, events::Events, profile, protocol};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

async fn invoke(core: &Core, method: &str, arguments: Value, sequence: u64) -> Value {
    serde_json::from_slice(
        &core
            .invoke(
                &serde_json::to_vec(&json!({"id":"call-1","method":method,"arguments":arguments}))
                    .unwrap(),
                sequence,
            )
            .await,
    )
    .unwrap()
}

#[tokio::test]
async fn init_registers_home_without_touching_config_or_creating_an_engine() {
    let home = tempfile::tempdir().unwrap();
    let original = b"not: [valid YAML";
    std::fs::write(home.path().join("config.yaml"), original).unwrap();
    let core = Core::new();
    let result = invoke(
        &core,
        "initClash",
        json!({"home-dir":home.path(),"version":35}),
        1,
    )
    .await;
    assert_eq!(result, json!({"id":"call-1","result":true}));
    assert_eq!(
        std::fs::read(home.path().join("config.yaml")).unwrap(),
        original
    );
    assert!(core.engine.read().is_none());
    assert_eq!(
        invoke(&core, "getIsInit", Value::Null, 2).await["result"],
        true
    );
    assert_eq!(
        invoke(&core, "getTraffic", json!(true), 3).await["result"],
        json!({"up":0,"down":0})
    );
    assert_eq!(
        invoke(&core, "getProxies", Value::Null, 4).await["result"],
        json!({"proxies":{},"all":[]})
    );
    core.shutdown().await;
}

#[tokio::test]
async fn newest_watch_intent_survives_an_older_call_finishing_later() {
    let core = Core::new();
    core.events.enabled.store(true, Ordering::Release);
    assert!(invoke(&core, "watchRoute", json!(false), 20)
        .await
        .get("error")
        .is_none());
    assert!(invoke(&core, "watchRoute", json!(true), 19)
        .await
        .get("error")
        .is_none());
    core.route_changed(false);
    assert!(core.events.batch().is_none());
    invoke(&core, "watchRoute", json!(true), 21).await;
    core.route_changed(false);
    let event: Value = serde_json::from_slice(&core.events.batch().unwrap()).unwrap();
    assert_eq!(event["method"], "message");
    assert_eq!(event["arguments"][0]["type"], "routeChanged");
    core.shutdown().await;
}

#[tokio::test]
async fn listener_state_advances_route_epochs_before_any_config_is_applied() {
    let home = tempfile::tempdir().unwrap();
    let core = Core::new();
    core.events.enabled.store(true, Ordering::Release);
    invoke(
        &core,
        "initClash",
        json!({"home-dir":home.path(),"version":35}),
        1,
    )
    .await;
    let initial = invoke(&core, "watchRoute", json!(true), 2).await;
    assert_eq!(
        initial["result"],
        json!({"core-epoch":0,"route-version":0,"running":false})
    );
    for (method, running, sequence, epoch) in
        [("startListener", true, 3, 1), ("stopListener", false, 5, 2)]
    {
        let response = invoke(&core, method, Value::Null, sequence).await;
        assert_eq!(response["result"], true);
        let event: Value = serde_json::from_slice(&core.events.batch().unwrap()).unwrap();
        let snapshot = invoke(&core, "watchRoute", json!(true), sequence + 1).await;
        assert_eq!(
            snapshot["result"],
            json!({"core-epoch":epoch,"route-version":epoch,"running":running})
        );
        assert_eq!(
            event["arguments"][0],
            json!({"type":"routeChanged","data":snapshot["result"]})
        );
    }
    core.shutdown().await;
}

#[tokio::test]
async fn errors_and_native_json_values_keep_the_go_envelope() {
    let core = Core::new();
    let response = invoke(&core, "watchRoute", json!("false"), 1).await;
    assert_eq!(response["error"]["code"], "invalid_arguments");
    assert_eq!(response["result"], Value::Null);
    assert_eq!(response["id"], "call-1");
    let response = invoke(&core, "unrecognized", json!({"nested":true}), 2).await;
    assert_eq!(response["error"]["code"], "not_implemented");
    let response = invoke(&core, "getConfig", json!(123), 3).await;
    assert_eq!(response["error"]["code"], "invalid_arguments");
    let broken: Value = serde_json::from_slice(&core.invoke(b"{", 4).await).unwrap();
    assert_eq!(broken["error"]["code"], "invalid_arguments");
}

#[test]
fn dns_and_traffic_bursts_cannot_evict_request_events() {
    let events = Events::default();
    events.enabled.store(true, Ordering::Relaxed);
    for index in 0..256 {
        events.push("request", json!({"id":index}));
    }
    for _ in 0..300 {
        events.push("dns", json!({}));
        events.push("requestTraffic", json!([]));
    }
    events.push("geoUpdate", json!({"type":"MMDB","updating":false}));
    let first: Value = serde_json::from_slice(&events.batch().unwrap()).unwrap();
    assert_eq!(first["arguments"][0]["type"], "geoUpdate");
    let mut requests = first["arguments"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["type"] == "request")
        .count();
    while let Some(bytes) = events.batch() {
        let batch: Value = serde_json::from_slice(&bytes).unwrap();
        requests += batch["arguments"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["type"] == "request")
            .count();
    }
    assert_eq!(requests, 256);
}

#[test]
fn profile_merge_keeps_outbounds_and_places_overlay_rules_first() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("profile.yaml");
    std::fs::write(&path,"mode: direct\nproxies:\n  - {name: custom, type: direct}\nproxy-groups: []\nrules:\n - MATCH,DIRECT\nsub-rules: {}\n").unwrap();
    let merged = profile::merge(
        &json!({"path":path,"overlay":"mode: rule\nrules:\n - DOMAIN,example.com,DIRECT\n"}),
        home.path(),
    )
    .unwrap();
    assert_eq!(merged["mode"], "rule");
    assert_eq!(merged["proxies"][0]["name"], "custom");
    assert_eq!(merged["rules"][0], "DOMAIN,example.com,DIRECT");
    assert_eq!(merged["rules"][1], "MATCH,DIRECT");
    let base = profile::base(path.to_str().unwrap()).unwrap();
    assert_eq!(base["digest"].as_str().unwrap().len(), 64);
    assert_eq!(base["proxies"], 1);
    assert!(base["config"].get("proxies").is_none());
}

#[test]
fn profile_parser_handles_aliases_order_and_duplicate_key_rejection() {
    let document=profile::parse("base: &base {type: direct}\nproxies:\n - <<: *base\n   name: node\nhosts:\n  b.example: 1.1.1.1\n  a.example: 8.8.8.8\n").unwrap();
    assert_eq!(document["proxies"][0]["type"], "direct");
    assert_eq!(
        document["hosts"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec!["b.example", "a.example"]
    );
    assert!(profile::parse("mode: rule\nmode: direct").is_err());
    assert!(profile::parse("[1, 2, 3]").is_err());
}

#[tokio::test]
async fn fused_setup_applies_valid_sources_and_preserves_config_on_rejection() {
    let home = tempfile::tempdir().unwrap();
    let core = Core::new();
    invoke(
        &core,
        "initClash",
        json!({"home-dir":home.path(),"version":35}),
        1,
    )
    .await;
    let mut base = json!({
        "path":"", "overlay":"",
        "sources":[
            {"id":7,"yaml":"proxies: [{name: broken, type: nonexistent}]"},
            {"id":8,"yaml":"proxies: [{name: node, type: socks5, server: 127.0.0.1, port: 1080}]\nproxy-groups: [{name: exit, type: select, proxies: [node]}]\nrules: ['MATCH,exit']"},
        ]
    });
    let applied = invoke(&core, "setupConfig", json!({"base":base}), 2).await;
    assert_eq!(applied["result"], "", "{applied}");
    let path = home.path().join("config.yaml");
    let before = std::fs::read(&path).unwrap();
    let saved = profile::read(path.to_str().unwrap()).unwrap();
    assert_eq!(saved["proxies"][0]["name"], "flclash-8-node");
    assert_eq!(saved["rules"], json!(["MATCH,flclash-8-exit"]));
    assert!(core.active().unwrap().proxy("flclash-8-exit").is_ok());
    assert!(core.active().unwrap().proxy("flclash-7-broken").is_err());

    base["sources"] = json!([{
        "id":8,
        "yaml":"unsupported-feature: true\nrules: ['MATCH,REJECT']",
    }]);
    let rejected = invoke(&core, "setupConfig", json!({"base":base}), 3).await;
    assert_eq!(
        rejected["error"]["code"], "unsupported_config",
        "{rejected}"
    );
    assert_eq!(rejected["error"]["details"]["path"], "unsupported-feature");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(core.active().unwrap().proxy("flclash-8-exit").is_ok());
    core.shutdown().await;
}

#[tokio::test]
async fn fused_provider_nodes_keep_group_filters_through_provider_reload() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("feed.yaml"),
        "proxies:\n- {name: node, type: socks5, server: 127.0.0.1, port: 1080}\n",
    )
    .unwrap();
    let core = Core::new();
    invoke(
        &core,
        "initClash",
        json!({"home-dir":home.path(),"version":35}),
        1,
    )
    .await;
    let base = json!({"sources":[{"id":2,"yaml":r#"
proxy-providers:
  feed:
    type: file
    path: feed.yaml
    override: {additional-prefix: local-}
proxy-groups:
  - {name: exit, type: select, use: [feed], filter: "^local-"}
rules: ["MATCH,exit"]
"#},{"id":3,"yaml":"rules: ['MATCH,DIRECT']"}]});
    let result = invoke(&core, "setupConfig", json!({"base":base}), 2).await;
    assert_eq!(result["result"], "", "{result}");
    let group = |response: Value| response["result"]["proxies"]["flclash-2-exit"]["all"].clone();
    let list = invoke(&core, "getProxies", Value::Null, 3).await;
    assert_eq!(group(list), json!(["flclash-2-local-node"]));
    let definition = invoke(
        &core,
        "getProxyDefinition",
        json!("flclash-2-local-node"),
        4,
    )
    .await;
    assert_eq!(
        definition["result"]["name"], "flclash-2-local-node",
        "{definition}"
    );
    let result = invoke(
        &core,
        "sideLoadExternalProvider",
        json!({
            "providerName":"flclash-2-feed",
            "data":"proxies:\n- {name: new, type: socks5, server: 127.0.0.1, port: 1081}\n"
        }),
        5,
    )
    .await;
    assert_eq!(result["result"], "", "{result}");
    assert_eq!(
        group(invoke(&core, "getProxies", Value::Null, 6).await),
        json!(["flclash-2-local-new"])
    );
    core.shutdown().await;
}

#[test]
fn staged_file_drop_leaves_the_last_good_config_intact() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("config.yaml");
    std::fs::write(&path, b"old").unwrap();
    let staged = profile::StagedFile::bytes(&path, b"new").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"old");
    drop(staged);
    assert_eq!(std::fs::read(&path).unwrap(), b"old");
    profile::StagedFile::bytes(&path, b"new")
        .unwrap()
        .commit()
        .unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"new");
}

const REWRITE_SOURCE: &str = r#"
proxies:
  - {name: first, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: second, type: socks5, server: 127.0.0.1, port: 1081}
proxy-groups:
  - {name: exit, type: select, proxies: [first, second]}
rules: ['DOMAIN,a.example,exit', 'MATCH,exit']
"#;

async fn rewrite_request(core: &Core, method: &str, arguments: Value) -> Value {
    Box::pin(invoke(core, method, arguments, core.next_sequence())).await
}

async fn initialize_rewrite(core: &Core, home: &std::path::Path) {
    let response = rewrite_request(core, "initClash", json!({"home-dir":home})).await;
    assert_eq!(response["result"], true, "{response}");
}

async fn compile_rewrite(core: &Core, sources: Value, overrides: Value) -> Value {
    rewrite_request(
        core,
        "buildProfile",
        json!({"rewrite":{"sources":sources,"overrides":overrides}}),
    )
    .await
}

async fn activate_rewrite(core: &Core, expected: Value, revision: &str, compiled: &Value) -> Value {
    assert!(compiled.get("error").is_none(), "{compiled}");
    rewrite_request(
        core,
        "setupConfig",
        json!({"rewrite":{
            "expected":expected,"revision":revision,"document":compiled["result"]["document"]
        }}),
    )
    .await
}

async fn config_snapshot(core: &Core) -> Value {
    let response = rewrite_request(core, "getConfigSnapshot", Value::Null).await;
    assert!(response.get("error").is_none(), "{response}");
    response["result"].clone()
}

#[cfg(windows)]
#[tokio::test]
async fn windows_rewrite_tun_requires_a_bound_session_before_starting_listeners() {
    let home = tempfile::tempdir().unwrap();
    let core = Core::new_ephemeral_rewrite();
    let init = rewrite_request(&core, "initClash", json!({"home-dir":home.path()})).await;
    assert_eq!(init["result"]["runtime-storage"], "memory", "{init}");
    let compiled = compile_rewrite(
        &core,
        json!([{"id":"1","yaml":"rules: ['MATCH,DIRECT']"}]),
        json!({"tun":{"enable":true,"device":"not-a-session-adapter","auto-route":false}}),
    )
    .await;
    let applied = activate_rewrite(&core, Value::Null, "1", &compiled).await;
    assert_eq!(applied["result"]["runningRevision"], "1", "{applied}");
    let denied = rewrite_request(&core, "startListener", Value::Null).await;
    assert_eq!(denied["error"]["code"], "permission_denied", "{denied}");
    assert_eq!(denied["error"]["details"]["path"], "tun");

    let compiled = compile_rewrite(
        &core,
        json!([{"id":"1","yaml":"rules: ['MATCH,DIRECT']"}]),
        json!({"tun":{"enable":false}}),
    )
    .await;
    let applied = activate_rewrite(&core, json!("1"), "2", &compiled).await;
    assert_eq!(applied["result"]["runningRevision"], "2", "{applied}");
    let restarted = rewrite_request(&core, "startListener", Value::Null).await;
    assert_eq!(restarted["result"], true, "{restarted}");
    core.shutdown().await;
}

#[tokio::test]
async fn rewrite_fusion_preserves_source_order_and_reports_bad_sources() {
    let core = Core::new();
    let b = "proxy-groups: [{name: exit, type: select, proxies: [DIRECT]}]\nrules: ['DOMAIN,b.example,exit','MATCH,DIRECT']";
    let result = compile_rewrite(
        &core,
        json!([
            {"id":"9007199254740993","yaml":REWRITE_SOURCE},
            {"id":"4","yaml":"broken: ["},
            {"id":"18446744073709551616","yaml":b}
        ]),
        json!({"mode":"global"}),
    )
    .await;
    assert_eq!(
        result["result"]["activeSourceIds"],
        json!(["9007199254740993", "18446744073709551616"])
    );
    assert_eq!(result["result"]["matchFallbackSource"], "9007199254740993");
    assert_eq!(result["result"]["issues"][0]["profile_id"], "4");
    let document = &result["result"]["document"];
    assert_eq!(document["mode"], "global");
    assert_eq!(
        document["rules"],
        json!([
            "DOMAIN,a.example,flclash-9007199254740993-exit",
            "DOMAIN,b.example,flclash-18446744073709551616-exit",
            "MATCH,flclash-9007199254740993-exit",
        ])
    );
    let result = compile_rewrite(
        &core,
        json!([
            {"id":"4","yaml":"broken: ["},
            {"id":"5","yaml":"proxy-groups: no"}
        ]),
        Value::Null,
    )
    .await;
    assert_eq!(result["error"]["code"], "core_error", "{result}");

    let rejected_group = compile_rewrite(
        &core,
        json!([{"id":"9","yaml":"proxy-groups: [{name: exit, type: select, proxies: [missing]}]"}]),
        Value::Null,
    )
    .await;
    assert_eq!(
        rejected_group["error"]["details"]["path"], "proxy-groups",
        "{rejected_group}"
    );
    assert_eq!(rejected_group["error"]["details"]["profileId"], "9");

    let result = compile_rewrite(
        &core,
        json!([
            {"id":"4","yaml":"rules: ['MATCH,unknown']"},
            {"id":"5","yaml":b},
            {"id":"6","format":"proxyList","yaml":"socks5://127.0.0.1:1083#local"}
        ]),
        Value::Null,
    )
    .await;
    assert_eq!(result["result"]["matchFallbackSource"], "5", "{result}");
    assert_eq!(result["result"]["issues"][0]["field"], "rules");
    assert_eq!(
        result["result"]["document"]["proxies"][0]["name"],
        "flclash-6-local"
    );
    core.shutdown().await;
}

#[tokio::test]
async fn rewrite_provider_rejection_preserves_revision_selection_and_runtime_file() {
    let home = tempfile::tempdir().unwrap();
    let runtime_path = home.path().join("config.yaml");
    let provider_path = home.path().join("provider.yaml");
    let provider = b"proxies: [{name: remote, type: socks5, server: 127.0.0.1, port: 1082}]\n";
    std::fs::write(&provider_path, provider).unwrap();
    let core = Core::new();
    initialize_rewrite(&core, home.path()).await;

    let source = format!(
        "{REWRITE_SOURCE}\nproxy-providers:\n  feed: {{type: file, path: provider.yaml}}\n"
    );
    let base = json!([{"id":"7","yaml":source}]);
    let first = compile_rewrite(&core, base.clone(), Value::Null).await;
    let applied = activate_rewrite(&core, Value::Null, "1", &first).await;
    assert_eq!(applied["result"]["runningRevision"], "1", "{applied}");
    let selection = rewrite_request(
        &core,
        "changeProxy",
        json!({"group-name":"flclash-7-exit","proxy-name":"flclash-7-second"}),
    )
    .await;
    assert_eq!(selection["result"]["changed"], true, "{selection}");
    assert!(core.active().unwrap().proxy("flclash-7-remote").is_ok());

    let mut draft = base;
    draft.as_array_mut().unwrap().push(json!({
        "id":"8","yaml":"proxy-providers: {broken: {type: file, path: missing.yaml}}"
    }));
    let second = compile_rewrite(&core, draft, Value::Null).await;
    let bytes = std::fs::read(&runtime_path).unwrap();
    let before = config_snapshot(&core).await;
    let rejected = activate_rewrite(&core, json!("1"), "2", &second).await;
    assert_eq!(
        rejected["error"]["code"], "provider_update_error",
        "{rejected}"
    );
    assert_eq!(rejected["error"]["details"]["profileId"], "8");
    assert_eq!(config_snapshot(&core).await, before);
    assert_eq!(std::fs::read(&runtime_path).unwrap(), bytes);
    assert_eq!(std::fs::read(&provider_path).unwrap(), provider);
    assert!(!home.path().join("missing.yaml").exists());
    core.shutdown().await;
}

#[tokio::test]
async fn rewrite_recovers_the_durable_revision_and_rejects_stale_activations() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("config.yaml");
    let sources = json!([{"id":"7","yaml":REWRITE_SOURCE}]);
    let core = Core::new();
    initialize_rewrite(&core, home.path()).await;
    let first = compile_rewrite(&core, sources.clone(), json!({"mode":"rule"})).await;
    let applied = activate_rewrite(&core, Value::Null, "9", &first).await;
    assert_eq!(applied["result"]["effect"], "reload", "{applied}");
    let selection = rewrite_request(
        &core,
        "changeProxy",
        json!({"group-name":"flclash-7-exit","proxy-name":"flclash-7-second"}),
    )
    .await;
    assert_eq!(selection["result"]["changed"], true, "{selection}");

    let second = compile_rewrite(&core, sources.clone(), json!({"mode":"direct"})).await;
    let third = compile_rewrite(&core, sources, json!({"mode":"global"})).await;
    let update = rewrite_request(
        &core,
        "updateConfig",
        json!({"rewrite":{
            "expected":"9","revision":"10","document":second["result"]["document"]
        }}),
    );
    let competing = activate_rewrite(&core, json!("9"), "11", &third);
    let (update, competing) = tokio::join!(update, competing);
    let (revision, mode) = if update["result"]["effect"] == "liveUpdate" {
        assert_eq!(
            competing["error"]["code"], "version_conflict",
            "{competing}"
        );
        ("10", "direct")
    } else {
        assert_eq!(update["error"]["code"], "version_conflict", "{update}");
        assert_eq!(competing["result"]["effect"], "liveUpdate", "{competing}");
        ("11", "global")
    };
    let snapshot = config_snapshot(&core).await;
    assert_eq!(snapshot["runningRevision"], revision);
    assert_eq!(snapshot["observation"]["mode"], mode);
    let bytes = std::fs::read(&path).unwrap();
    core.shutdown().await;

    let new_core = Core::new();
    initialize_rewrite(&new_core, home.path()).await;
    assert_eq!(
        config_snapshot(&new_core).await["runningRevision"],
        Value::Null
    );
    assert_eq!(
        activate_rewrite(&new_core, Value::Null, "12", &second).await["error"]["code"],
        "version_conflict"
    );
    for _ in 0..2 {
        let recovered = rewrite_request(
            &new_core,
            "setupConfig",
            json!({"rewrite":{"recover":true}}),
        )
        .await;
        assert_eq!(recovered["result"], true, "{recovered}");
        assert_eq!(config_snapshot(&new_core).await, snapshot);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
    new_core.shutdown().await;
}

#[tokio::test]
async fn ephemeral_rewrite_builds_and_reloads_without_writing_runtime_documents() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("config.yaml");
    let previous = b"x-flclash-rewrite-revision: '99'\nmode: rule\n";
    std::fs::write(&path, previous).unwrap();
    let responses = home.path().join("responses");
    std::fs::create_dir(&responses).unwrap();
    std::fs::write(responses.join("sentinel"), b"previous owner").unwrap();

    let core = Core::new_ephemeral_rewrite();
    let initialized = rewrite_request(&core, "initClash", json!({"home-dir":home.path()})).await;
    assert_eq!(initialized["result"], json!({"runtime-storage":"memory"}));
    let recover = rewrite_request(&core, "setupConfig", json!({"rewrite":{"recover":true}})).await;
    assert_eq!(recover["error"]["code"], "unsupported_config");
    assert!(config_snapshot(&core).await["runningRevision"].is_null());

    let marker = "x".repeat(protocol::SPILL_THRESHOLD + 1);
    let source = format!("x-opaque: {marker}\nrules: ['MATCH,DIRECT']");
    let compiled = compile_rewrite(&core, json!([{"id":"1","yaml":source}]), Value::Null).await;
    assert!(compiled.get("file").is_none());
    assert_eq!(
        compiled["result"]["document"]["x-opaque"]
            .as_str()
            .unwrap()
            .len(),
        marker.len()
    );
    let first = activate_rewrite(&core, Value::Null, "1", &compiled).await;
    assert_eq!(first["result"]["runningRevision"], "1");
    let mut reloaded = compiled;
    reloaded["result"]["document"]["mixed-port"] = json!(12345);
    let second = activate_rewrite(&core, json!("1"), "2", &reloaded).await;
    assert_eq!(second["result"]["effect"], "reload", "{second}");
    let mut patched = reloaded["result"]["document"].clone();
    patched["mode"] = json!("direct");
    let updated = rewrite_request(
        &core,
        "updateConfig",
        json!({"rewrite":{
            "expected":"2","revision":"3","document":patched
        }}),
    )
    .await;
    assert_eq!(updated["result"]["effect"], "liveUpdate", "{updated}");
    assert_eq!(config_snapshot(&core).await["runningRevision"], "3");
    core.shutdown().await;

    assert_eq!(std::fs::read(path).unwrap(), previous);
    let entries = std::fs::read_dir(responses)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].file_name(), "sentinel");
}

#[tokio::test]
async fn changed_remote_provider_is_validated_without_replacing_the_working_cache() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let good = "proxies: [{name: remote, type: socks5, server: 127.0.0.1, port: 1082}]\n";
    let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = peer.accept().await {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 4096 {
                match stream.read_u8().await {
                    Ok(byte) => request.push(byte),
                    Err(_) => break,
                }
            }
            let body = if request.starts_with(b"GET /good ") {
                good
            } else {
                "proxies: ["
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    let home = tempfile::tempdir().unwrap();
    let core = Core::new();
    initialize_rewrite(&core, home.path()).await;
    let source = |path| {
        json!([{"id":"7","yaml":format!(
            "proxy-providers:\n  feed: {{type: http, url: 'http://{address}/{path}', path: shared.yaml}}\n{REWRITE_SOURCE}"
        )}])
    };

    let first = compile_rewrite(&core, source("good"), Value::Null).await;
    let first_path = first["result"]["document"]["proxy-providers"]["flclash-7-feed"]["path"]
        .as_str()
        .unwrap();
    let applied = activate_rewrite(&core, Value::Null, "1", &first).await;
    assert_eq!(applied["result"]["runningRevision"], "1", "{applied}");
    let runtime = home.path().join("config.yaml");
    let bytes = std::fs::read(&runtime).unwrap();
    let before = config_snapshot(&core).await;

    let second = compile_rewrite(&core, source("bad"), Value::Null).await;
    let second_path = second["result"]["document"]["proxy-providers"]["flclash-7-feed"]["path"]
        .as_str()
        .unwrap();
    assert_ne!(second_path, first_path);
    let rejected = activate_rewrite(&core, json!("1"), "2", &second).await;
    assert_eq!(
        rejected["error"]["code"], "provider_update_error",
        "{rejected}"
    );
    assert_eq!(std::fs::read(&runtime).unwrap(), bytes);
    assert_eq!(config_snapshot(&core).await, before);
    assert_eq!(
        std::fs::read(home.path().join(first_path)).unwrap(),
        good.as_bytes()
    );
    assert!(!home.path().join(second_path).exists());
    assert!(!home.path().join("shared.yaml").exists());
    core.shutdown().await;
    server.abort();
}

#[cfg(windows)]
#[tokio::test]
async fn rewrite_renaming_failure_restores_previous_engine_and_selection() {
    use std::os::windows::fs::OpenOptionsExt;

    let home = tempfile::tempdir().unwrap();
    let core = Core::new();
    initialize_rewrite(&core, home.path()).await;
    let first = compile_rewrite(
        &core,
        json!([{"id":"7","yaml":REWRITE_SOURCE}]),
        Value::Null,
    )
    .await;
    assert_eq!(
        activate_rewrite(&core, Value::Null, "1", &first).await["result"]["runningRevision"],
        "1"
    );
    let selection = rewrite_request(
        &core,
        "changeProxy",
        json!({"group-name":"flclash-7-exit","proxy-name":"flclash-7-second"}),
    )
    .await;
    assert_eq!(selection["result"]["changed"], true, "{selection}");
    let before = config_snapshot(&core).await;
    let path = home.path().join("config.yaml");
    let bytes = std::fs::read(&path).unwrap();
    let without_delete_sharing = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(3)
        .open(&path)
        .unwrap();
    let candidate = compile_rewrite(
        &core,
        json!([{"id":"8","yaml":"rules: ['MATCH,REJECT']"}]),
        Value::Null,
    )
    .await;
    let rejected = activate_rewrite(&core, json!("1"), "2", &candidate).await;
    assert!(
        rejected["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("Commit")),
        "{rejected}"
    );
    assert_eq!(config_snapshot(&core).await, before);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    drop(without_delete_sharing);
    core.shutdown().await;
}

#[test]
fn runtime_masks_network_listeners_without_mutating_the_saved_document() {
    let document = json!({"mixed-port":7890,"dns":{"enable":true,"listen":"127.0.0.1:5353"},"tun":{"enable":true,"stack":"gvisor"},"external-controller":"127.0.0.1:9090","proxies":[{"type":"direct","name":"n"}]});
    let runtime = profile::runtime_document(&document, false, false).unwrap();
    assert!(runtime.get("mixed-port").is_none());
    assert!(runtime.get("external-controller").is_none());
    assert!(runtime["dns"].get("listen").is_none());
    assert_eq!(runtime["tun"]["enable"], false);
    assert_eq!(document["tun"]["enable"], true);
    assert_eq!(runtime["strict"], true);
}

#[test]
fn runtime_adapts_tun_names_without_rewriting_shared_settings() {
    for device in ["FlClash", "FlClashX", "", "utun7"] {
        let document = json!({"tun":{"enable":true,"device":device}});
        let original = document.clone();
        let runtime = profile::runtime_document(&document, true, false).unwrap();
        let automatic = device.is_empty()
            || (cfg!(target_os = "macos") && matches!(device, "FlClash" | "FlClashX"));
        assert_eq!(
            runtime["tun"].get("device").and_then(Value::as_str),
            (!automatic).then_some(device)
        );
        assert_eq!(runtime["tun"]["enable"], true);
        assert_eq!(document, original);
    }
}

#[test]
fn response_has_no_double_encoded_result_or_empty_optional_fields() {
    let bytes = protocol::encode(protocol::Response {
        id: Some("1".into()),
        result: json!({"items":[true,1]}),
        error: None,
        file: None,
    });
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"id":"1","result":{"items":[true,1]}})
    );
}
