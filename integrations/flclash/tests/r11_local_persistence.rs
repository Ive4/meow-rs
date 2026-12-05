use flclash::{core::Core, profile};
use serde_json::{json, Value};
use std::{path::Path, sync::Arc};

const GROUP: &str = "flclash-7-exit";

async fn request(core: &Core, method: &str, arguments: Value) -> Value {
    let call =
        serde_json::to_vec(&json!({"id":"local","method":method,"arguments":arguments})).unwrap();
    serde_json::from_slice(&Box::pin(core.invoke(&call, core.next_sequence())).await).unwrap()
}

async fn initialized(home: &Path) -> Arc<Core> {
    let core = Core::new();
    let initialized = request(&core, "initClash", json!({"home-dir":home})).await;
    assert_eq!(initialized["result"], true, "{initialized}");
    core
}

async fn compile(core: &Core, mode: &str) -> Value {
    let yaml = format!(
        "mode: {mode}\nproxy-providers: {{nodes: {{type: file, path: nodes.yaml}}}}\n\
        proxy-groups: [{{name: exit, type: select, use: [nodes]}}]\nrules: ['MATCH,exit']"
    );
    let build = request(
        core,
        "buildProfile",
        json!({"rewrite":{"sources":[{"id":"7","yaml":yaml}]}}),
    )
    .await;
    assert!(build.get("error").is_none(), "{build}");
    build["result"]["document"].clone()
}

async fn apply(
    core: &Core,
    method: &str,
    expected: Option<&str>,
    revision: &str,
    document: Value,
) -> Value {
    request(
        core,
        method,
        json!({"rewrite":{
            "expected":expected,"revision":revision,"document":document
        }}),
    )
    .await
}

fn write_provider(home: &Path, name: &str) {
    std::fs::write(
        home.join("nodes.yaml"),
        format!("proxies: [{{name: {name}, type: socks5, server: 127.0.0.1, port: 1080}}]\n"),
    )
    .unwrap();
}

fn persisted(home: &Path) -> Value {
    profile::read(home.join("config.yaml").to_str().unwrap()).unwrap()
}

fn provider_snapshot(config: &Value) -> &str {
    config["x-flclash-provider-files"]["proxy-providers"]["flclash-7-nodes"]
        .as_str()
        .unwrap()
}

async fn assert_nodes(core: &Core, name: &str) {
    let proxies = request(core, "getProxies", Value::Null).await;
    assert_eq!(
        proxies["result"]["proxies"][GROUP]["all"],
        json!([name]),
        "{proxies}"
    );
}

#[tokio::test]
async fn mode_update_reuses_committed_provider_snapshot() {
    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    write_provider(home.path(), "original");
    let initial = compile(&core, "rule").await;
    let applied = apply(&core, "setupConfig", None, "1", initial).await;
    assert_eq!(applied["result"]["runningRevision"], "1", "{applied}");
    let saved = persisted(home.path());
    let previous_path = home.path().join(provider_snapshot(&saved));
    let previous_bytes = std::fs::read(&previous_path).unwrap();
    assert_nodes(&core, "flclash-7-original").await;

    write_provider(home.path(), "edited");
    let candidate = compile(&core, "direct").await;
    let mut changed_rules = candidate.clone();
    changed_rules["rules"] = json!(["MATCH,REJECT"]);
    let rejected = apply(&core, "updateConfig", Some("1"), "2", changed_rules.clone()).await;
    assert_eq!(rejected["error"]["code"], "invalid_arguments", "{rejected}");
    let updated = apply(&core, "updateConfig", Some("1"), "2", candidate).await;
    assert_eq!(
        updated["result"],
        json!({"runningRevision":"2","effect":"liveUpdate"}),
        "{updated}"
    );
    let updated_config = persisted(home.path());
    assert_eq!(updated_config["mode"], "direct");
    assert_eq!(
        provider_snapshot(&updated_config),
        provider_snapshot(&saved)
    );
    assert_nodes(&core, "flclash-7-original").await;

    let applied = apply(&core, "setupConfig", Some("2"), "3", changed_rules).await;
    assert_eq!(
        applied["result"],
        json!({"runningRevision":"3","effect":"reload"}),
        "{applied}"
    );
    let current = persisted(home.path());
    assert_ne!(provider_snapshot(&current), provider_snapshot(&saved));
    assert_eq!(std::fs::read(&previous_path).unwrap(), previous_bytes);
    assert_eq!(
        std::fs::read(home.path().join(provider_snapshot(&current))).unwrap(),
        std::fs::read(home.path().join("nodes.yaml")).unwrap(),
    );
    assert_nodes(&core, "flclash-7-edited").await;
    core.shutdown().await;
}

#[cfg(windows)]
#[tokio::test]
async fn committed_revision_recovers_under_a_nonreplaceable_read_handle() {
    use std::os::windows::fs::OpenOptionsExt;

    let home = tempfile::tempdir().unwrap();
    let core = initialized(home.path()).await;
    write_provider(home.path(), "committed");
    let document = compile(&core, "global").await;
    let applied = apply(&core, "setupConfig", None, "1", document).await;
    assert_eq!(applied["result"]["runningRevision"], "1", "{applied}");
    core.shutdown().await;

    let path = home.path().join("config.yaml");
    let before = std::fs::read(&path).unwrap();
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    let read_handle = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(3)
        .open(&path)
        .unwrap();
    write_provider(home.path(), "draft");

    let restarted = initialized(home.path()).await;
    let recovered = request(
        &restarted,
        "setupConfig",
        json!({"rewrite":{"recover":true}}),
    )
    .await;
    assert_eq!(recovered["result"], true, "{recovered}");
    let snapshot = request(&restarted, "getConfigSnapshot", Value::Null).await;
    assert_eq!(snapshot["result"]["runningRevision"], "1");
    assert_eq!(snapshot["result"]["observation"]["mode"], "global");

    let candidate = compile(&restarted, "direct").await;
    let rejected = apply(&restarted, "updateConfig", Some("1"), "2", candidate).await;
    assert!(
        rejected["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("Commit")),
        "{rejected}"
    );
    assert_eq!(
        request(&restarted, "getConfigSnapshot", Value::Null).await,
        snapshot
    );
    assert_nodes(&restarted, "flclash-7-committed").await;
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        modified
    );
    restarted.shutdown().await;
    drop(read_handle);
}
