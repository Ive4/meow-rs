use flclash::core::Core;
use serde_json::{json, Value};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
};

const SHARED: &str = "flclash-7-shared";
const FEED_A: &str = "flclash-7-feed-a";
const FEED_B: &str = "flclash-7-feed-b";
const FROM_A: &str = "flclash-7-from-a";
const FROM_B: &str = "flclash-7-from-b";
const BOTH: &str = "flclash-7-both";
const BOTH_SELECTOR: &str = "flclash-7-both-select";
const URL: &str = "http://127.0.0.1:1/health";

async fn invoke(core: &Core, method: &str, arguments: Value) -> Value {
    let call = json!({"id":"fixture","method":method,"arguments":arguments});
    let input = serde_json::to_vec(&call).unwrap();
    let response = Box::pin(core.invoke(&input, core.next_sequence())).await;
    serde_json::from_slice(&response).unwrap()
}

async fn configured(home: &Path, document: Value) -> Arc<Core> {
    let core = Core::new();
    let init = invoke(&core, "initClash", json!({"home-dir":home,"version":35})).await;
    assert_eq!(init["result"], true, "{init}");
    let path = home.join("fixture.yaml");
    let yaml = serde_saphyr::to_string(&document).unwrap();
    std::fs::write(&path, &yaml).unwrap();
    let result = invoke(
        &core,
        "setupConfig",
        json!({"base":{"path":path,"overlay":yaml},"test-url":URL}),
    )
    .await;
    assert_eq!(result["result"], "", "{result}");
    core
}

fn provider(home: &Path, provider_name: &str, port: u16) -> Value {
    let path = home.join(format!("{provider_name}.yaml"));
    std::fs::write(
        &path,
        format!("proxies:\n - {{name: {SHARED}, type: http, server: 127.0.0.1, port: {port}}}\n"),
    )
    .unwrap();
    json!({"type":"file","path":path})
}

async fn with_providers(home: &Path, port_a: u16, port_b: u16) -> Arc<Core> {
    let mut provider_a = provider(home, FEED_A, port_a);
    provider_a["health-check"] = json!({"url":URL,"timeout":1500});
    configured(
        home,
        json!({
            "dns":{"enable":false},
            "proxy-providers":{(FEED_A):provider_a,(FEED_B):provider(home, FEED_B, port_b)},
            "proxy-groups":[
                {"name":FROM_A,"type":"select","proxies":["DIRECT"],"use":[FEED_A]},
                {"name":FROM_B,"type":"select","use":[FEED_B]},
                {"name":BOTH,"type":"url-test","proxies":["DIRECT"],"use":[FEED_B,FEED_A],"url":URL,"interval":0},
                {"name":BOTH_SELECTOR,"type":"select","proxies":["DIRECT"],"use":[FEED_B,FEED_A]},
                {"name":"repeated","type":"select","proxies":["REJECT","REJECT"]}
            ],
            "rules":["MATCH,DIRECT"]
        }),
    )
    .await
}

async fn proxy_request(stream: &mut BufReader<TcpStream>) -> Option<String> {
    let mut line = String::new();
    let mut request = String::new();
    for head in [&mut line, &mut request] {
        if stream.read_line(head).await.ok()? == 0 {
            return None;
        }
        loop {
            let mut header = String::new();
            if stream.read_line(&mut header).await.ok()? == 0 || header == "\r\n" {
                break;
            }
        }
        if head.starts_with("CONNECT ") {
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .ok()?;
        }
    }
    request.starts_with("GET ").then_some(request)
}

async fn local_proxy(
    name: &'static str,
    requests: mpsc::UnboundedSender<(&'static str, String)>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = BufReader::new(stream);
            if let Some(request) = proxy_request(&mut stream).await {
                requests.send((name, request)).unwrap();
                tokio::time::sleep(Duration::from_millis(40)).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await;
            }
        }
    });
    (port, task)
}

fn assert_invalid(response: Value) {
    assert_eq!(response["error"]["code"], "invalid_arguments", "{response}");
    assert_eq!(response["result"], Value::Null, "{response}");
}

#[tokio::test]
async fn delay_dials_the_member_in_each_groups_provider_slot() {
    let (requests, mut received) = mpsc::unbounded_channel();
    let (port_a, proxy_a) = local_proxy("a", requests.clone()).await;
    let (port_b, proxy_b) = local_proxy("b", requests).await;
    let home = tempfile::tempdir().unwrap();
    let core = with_providers(home.path(), port_a, port_b).await;

    let explicit_url = format!("{URL}?source=b");
    for (group, request_url, returned_url, path, timeout, proxy) in [
        (FROM_A, "", URL, "/health", 1, "a"),
        (
            FROM_B,
            &explicit_url,
            &explicit_url,
            "/health?source=b",
            1500,
            "b",
        ),
    ] {
        let response = invoke(
            &core,
            "testGroupMemberDelay",
            json!({"group-name":group,"proxy-name":SHARED,"test-url":request_url,"timeout":timeout}),
        )
        .await;
        let result = &response["result"];
        assert_eq!(result["url"], returned_url, "{response}");
        assert_eq!(result["name"], SHARED, "{response}");
        assert!(
            result["value"].as_u64().is_some_and(|delay| delay > 0),
            "{response}"
        );
        assert_eq!(
            received.try_recv().unwrap(),
            (proxy, format!("GET {path} HTTP/1.1\r\n"))
        );
    }

    let timeout = invoke(
        &core,
        "testGroupMemberDelay",
        json!({"group-name":FROM_B,"proxy-name":SHARED,"test-url":URL,"timeout":1}),
    )
    .await;
    assert_eq!(
        timeout["result"],
        json!({"url":URL,"name":SHARED,"value":-1}),
        "{timeout}"
    );

    let legacy = invoke(
        &core,
        "asyncTestDelay",
        json!({"proxy-name":SHARED,"test-url":"","timeout":1}),
    )
    .await;
    assert_eq!(legacy["result"]["url"], URL, "{legacy}");
    assert_eq!(legacy["result"]["name"], SHARED, "{legacy}");
    assert!(
        legacy["result"]["value"]
            .as_u64()
            .is_some_and(|delay| delay > 0),
        "{legacy}"
    );
    proxy_a.abort();
    proxy_b.abort();
    core.shutdown().await;
}

#[tokio::test]
async fn listing_uses_one_member_snapshot_for_history_and_ambiguity() {
    let home = tempfile::tempdir().unwrap();
    let core = with_providers(home.path(), 1, 2).await;
    let engine = core.active().unwrap();
    engine.state.proxy_providers.get(FEED_A).unwrap().proxies()[0]
        .health()
        .record_delay(17);
    engine.state.proxy_providers.get(FEED_B).unwrap().proxies()[0]
        .health()
        .record_delay(43);

    let listing = invoke(&core, "getProxies", Value::Null).await;
    let proxies = &listing["result"]["proxies"];
    for (group, all, delays, ambiguous) in [
        (
            FROM_A,
            json!(["DIRECT", SHARED]),
            json!([null, 17]),
            json!([]),
        ),
        (FROM_B, json!([SHARED]), json!([43]), json!([])),
        (
            BOTH,
            json!(["DIRECT", SHARED, SHARED]),
            json!([null, 43, 17]),
            json!([SHARED]),
        ),
        (
            BOTH_SELECTOR,
            json!(["DIRECT", SHARED, SHARED]),
            json!([null, 43, 17]),
            json!([SHARED]),
        ),
        (
            "repeated",
            json!(["REJECT", "REJECT"]),
            json!([null, null]),
            json!([]),
        ),
    ] {
        assert_eq!(proxies[group]["all"], all, "{listing}");
        assert_eq!(proxies[group]["memberDelays"], delays, "{listing}");
        assert_eq!(proxies[group]["ambiguousMembers"], ambiguous, "{listing}");
    }
    assert!(proxies["DIRECT"].get("memberDelays").is_none());
    assert!(proxies["DIRECT"].get("ambiguousMembers").is_none());
    core.shutdown().await;
}

#[tokio::test]
async fn scoped_actions_reject_distinct_members_with_the_same_name() {
    let home = tempfile::tempdir().unwrap();
    let core = with_providers(home.path(), 1, 2).await;
    for arguments in [
        json!({"proxy-name":SHARED}),
        json!({"group-name":"DIRECT","proxy-name":SHARED}),
        json!({"group-name":FEED_A,"proxy-name":SHARED}),
        json!({"group-name":FROM_B,"proxy-name":"DIRECT"}),
        json!({"group-name":BOTH,"proxy-name":SHARED}),
    ] {
        assert_invalid(invoke(&core, "testGroupMemberDelay", arguments).await);
    }
    for group in [BOTH, BOTH_SELECTOR] {
        let response = invoke(
            &core,
            "changeProxyVerified",
            json!({"group-name":group,"proxy-name":SHARED}),
        )
        .await;
        assert_eq!(
            response["error"]["code"], "unsupported_config",
            "{response}"
        );
        assert_eq!(response["result"], Value::Null, "{response}");
    }
    assert!(!home.path().join("selector-cache.json").exists());
    let repeated = invoke(
        &core,
        "testGroupMemberDelay",
        json!({"group-name":"repeated","proxy-name":"REJECT","timeout":1000}),
    )
    .await;
    assert_eq!(
        repeated["result"],
        json!({"url":URL,"name":"REJECT","value":-2}),
        "{repeated}"
    );
    core.shutdown().await;
}

#[tokio::test]
async fn verified_selector_accepts_a_single_instance_and_acknowledges_no_ops() {
    let home = tempfile::tempdir().unwrap();
    let core = configured(
        home.path(),
        json!({
            "dns":{"enable":false},
            "proxy-groups":[{"name":"manual","type":"select","proxies":["DIRECT","REJECT","REJECT"]}],
            "rules":["MATCH,DIRECT"]
        }),
    )
    .await;
    let engine = core.active().unwrap();
    let group = engine.state.tunnel.proxy("manual").unwrap();
    engine
        .state
        .tunnel
        .proxy("REJECT")
        .unwrap()
        .health()
        .set_alive(false);
    let cache = home.path().join("selector-cache.json");

    for (member, changed) in [("DIRECT", false), ("REJECT", true), ("REJECT", false)] {
        let reply = invoke(
            &core,
            "changeProxyVerified",
            json!({"group-name":"manual","proxy-name":member}),
        )
        .await;
        assert_eq!(
            reply["result"],
            json!({"message":"","changed":changed}),
            "{reply}"
        );
        assert_eq!(group.current().as_deref(), Some(member));
        let memo: Value = serde_json::from_slice(&std::fs::read(&cache).unwrap()).unwrap();
        assert_eq!(memo["manual"], member);
    }
    let before = std::fs::read(&cache).unwrap();
    assert_invalid(
        invoke(
            &core,
            "changeProxyVerified",
            json!({"group-name":"manual","proxy-name":"missing"}),
        )
        .await,
    );
    assert_eq!(group.current().as_deref(), Some("REJECT"));
    assert_eq!(std::fs::read(&cache).unwrap(), before);
    core.shutdown().await;
}

#[tokio::test]
async fn verified_failure_leaves_automatic_and_previous_pins_untouched() {
    let home = tempfile::tempdir().unwrap();
    let core = configured(
        home.path(),
        json!({
            "dns":{"enable":false},
            "proxy-groups":[
                {"name":"auto-url","type":"url-test","proxies":["DIRECT","COMPATIBLE","REJECT"],"url":URL,"interval":0},
                {"name":"auto-fallback","type":"fallback","proxies":["DIRECT","COMPATIBLE","REJECT"],"url":URL,"interval":0},
                {"name":"dead-first","type":"url-test","proxies":["REJECT","DIRECT"],"url":URL,"interval":0},
                {"name":"manual","type":"select","proxies":["DIRECT","REJECT"]}
            ],
            "rules":["MATCH,DIRECT"]
        }),
    )
    .await;
    let engine = core.active().unwrap();
    let dead = engine.state.tunnel.proxy("REJECT").unwrap();
    dead.health().record_delay(0);
    let verified = |group, member| {
        invoke(
            &core,
            "changeProxyVerified",
            json!({"group-name":group,"proxy-name":member}),
        )
    };
    let fixed = |group: &str| {
        engine
            .state
            .tunnel
            .proxy(group)
            .unwrap()
            .selection()
            .unwrap()
            .fixed()
            .unwrap()
    };
    let cache_path = home.path().join("selector-cache.json");
    assert!(!cache_path.exists());

    let failure = verified("dead-first", "REJECT").await;
    assert_eq!(
        failure["error"]["code"], "selection_not_applied",
        "{failure}"
    );
    assert_eq!(fixed("dead-first"), "");
    assert!(!cache_path.exists());
    for group in ["auto-url", "auto-fallback"] {
        let before = std::fs::read(&cache_path).ok();
        let failure = verified(group, "REJECT").await;
        assert_eq!(
            failure["error"]["code"], "selection_not_applied",
            "{failure}"
        );
        assert_eq!(fixed(group), "");
        assert_eq!(std::fs::read(&cache_path).ok(), before);

        let success = verified(group, "COMPATIBLE").await;
        assert_eq!(
            success["result"],
            json!({"message":"","changed":true}),
            "{success}"
        );
        assert_eq!(fixed(group), "COMPATIBLE");
        let same = verified(group, "COMPATIBLE").await;
        assert_eq!(
            same["result"],
            json!({"message":"","changed":false}),
            "{same}"
        );

        let before = std::fs::read(&cache_path).unwrap();
        let failure = verified(group, "REJECT").await;
        assert_eq!(
            failure["error"]["code"], "selection_not_applied",
            "{failure}"
        );
        assert_eq!(fixed(group), "COMPATIBLE");
        assert_eq!(std::fs::read(&cache_path).unwrap(), before);
        assert_eq!(
            engine
                .state
                .tunnel
                .proxy(group)
                .unwrap()
                .current()
                .as_deref(),
            Some("COMPATIBLE"),
        );
    }
    let cache: Value = serde_json::from_slice(&std::fs::read(cache_path).unwrap()).unwrap();
    assert!(cache.get("dead-first").is_none());
    assert_eq!(cache["auto-url"], "COMPATIBLE");
    assert_eq!(cache["auto-fallback"], "COMPATIBLE");

    assert_invalid(verified("auto-url", "missing").await);
    let legacy = invoke(
        &core,
        "changeProxy",
        json!({"group-name":"manual","proxy-name":"REJECT"}),
    )
    .await;
    assert_eq!(
        legacy["result"],
        json!({"message":"","changed":true}),
        "{legacy}"
    );
    let legacy_auto = invoke(
        &core,
        "changeProxy",
        json!({"group-name":"auto-url","proxy-name":"REJECT"}),
    )
    .await;
    assert_eq!(
        legacy_auto["result"],
        json!({"message":"","changed":true}),
        "{legacy_auto}"
    );
    assert_eq!(fixed("auto-url"), "REJECT");
    core.shutdown().await;
}

#[tokio::test]
async fn fallback_failure_preserves_the_memo_of_a_pin_already_cleared_in_memory() {
    let home = tempfile::tempdir().unwrap();
    let core = configured(
        home.path(),
        json!({
            "dns":{"enable":false},
            "proxy-groups":[
                {"name":"fallback","type":"fallback","proxies":["DIRECT","COMPATIBLE","REJECT"],"url":URL,"interval":0}
            ],
            "rules":["MATCH,DIRECT"]
        }),
    )
    .await;
    let engine = core.active().unwrap();
    let group = engine.state.tunnel.proxy("fallback").unwrap();
    let selection = group.selection().unwrap();
    let pin = invoke(
        &core,
        "changeProxy",
        json!({"group-name":"fallback","proxy-name":"COMPATIBLE"}),
    )
    .await;
    assert_eq!(pin["result"], json!({"message":"","changed":true}));
    let cache_path = home.path().join("selector-cache.json");
    let before = std::fs::read(&cache_path).unwrap();
    let memo: Value = serde_json::from_slice(&before).unwrap();
    assert_eq!(memo["fallback"], "COMPATIBLE");

    for member in ["COMPATIBLE", "REJECT"] {
        engine
            .state
            .tunnel
            .proxy(member)
            .unwrap()
            .health()
            .set_alive(false);
    }
    for expected_pin in ["COMPATIBLE", ""] {
        if expected_pin.is_empty() {
            assert_eq!(group.current().as_deref(), Some("DIRECT"));
        }
        assert_eq!(selection.fixed().as_deref(), Some(expected_pin));
        let failure = invoke(
            &core,
            "changeProxyVerified",
            json!({"group-name":"fallback","proxy-name":"REJECT"}),
        )
        .await;
        assert_eq!(
            failure["error"]["code"], "selection_not_applied",
            "{failure}"
        );
        assert_eq!(selection.fixed().as_deref(), Some(expected_pin));
        assert_eq!(std::fs::read(&cache_path).unwrap(), before);
    }
    core.shutdown().await;
}

#[tokio::test]
async fn fallback_probe_commits_only_when_the_probed_provider_instance_survives() {
    for replace in [true, false] {
        let home = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (received, pending) = oneshot::channel();
        let (respond, response) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            assert_eq!(
                proxy_request(&mut stream).await.as_deref(),
                Some("GET /health HTTP/1.1\r\n")
            );
            received.send(()).unwrap();
            response.await.unwrap();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let core = configured(
            home.path(),
            json!({
                "dns":{"enable":false},
                "proxy-providers":{(FEED_A):provider(home.path(), FEED_A, port)},
                "proxy-groups":[
                    {"name":"fallback","type":"fallback","proxies":["DIRECT"],"use":[FEED_A],"url":URL,"interval":0}
                ],
                "rules":["MATCH,DIRECT"]
            }),
        )
        .await;
        let engine = core.active().unwrap();
        let group = engine.state.tunnel.proxy("fallback").unwrap();
        let feed = Arc::clone(&engine.state.proxy_providers.get(FEED_A).unwrap());
        let old = Arc::clone(&feed.proxies()[0]);
        old.health().set_alive(false);
        let cache = home.path().join("selector-cache.json");
        assert!(!cache.exists());

        let selection_core = Arc::clone(&core);
        let attempt = tokio::spawn(async move {
            invoke(
                &selection_core,
                "changeProxyVerified",
                json!({"group-name":"fallback","proxy-name":SHARED}),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), pending)
            .await
            .expect("selection should probe the dead member")
            .unwrap();
        let pinned_during_probe = group.selection().unwrap().fixed();
        let cached_during_probe = cache.exists();
        if replace {
            let new_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            provider(
                home.path(),
                FEED_A,
                new_listener.local_addr().unwrap().port(),
            );
            feed.refresh().await.unwrap();
            let replacement = Arc::clone(&feed.proxies()[0]);
            assert_eq!(replacement.name(), SHARED);
            assert!(!Arc::ptr_eq(&replacement, &old));
            assert!(replacement.alive());
        }
        respond.send(()).unwrap();
        server.await.unwrap();
        let answer = attempt.await.unwrap();
        assert!(old.alive(), "the original probe must succeed");
        if replace {
            assert_eq!(answer["error"]["code"], "selection_not_applied", "{answer}");
            assert_eq!(group.selection().unwrap().fixed().as_deref(), Some(""));
            assert!(!cache.exists(), "failed probe selection created a memo");
        } else {
            assert_eq!(
                answer["result"],
                json!({"message":"","changed":true}),
                "{answer}"
            );
            assert_eq!(group.selection().unwrap().fixed().as_deref(), Some(SHARED));
            let memo: Value = serde_json::from_slice(&std::fs::read(&cache).unwrap()).unwrap();
            assert_eq!(memo["fallback"], SHARED);
        }
        assert_eq!(pinned_during_probe.as_deref(), Some(""));
        assert!(!cached_during_probe, "probe exposed a speculative memo");
        core.shutdown().await;
    }
}
