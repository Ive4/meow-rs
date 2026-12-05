use async_trait::async_trait;
use flclash::core::Core;
use meow_common::{
    AdapterType, DelayHistory, MeowError, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
use serde_json::{json, Value};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc::{sync_channel, Receiver, SyncSender},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const FEED: &str = "review-feed";
const URL: &str = "http://127.0.0.1:1/health";
const WAIT: Duration = Duration::from_secs(5);

async fn invoke(core: &Core, method: &str, arguments: Value) -> Value {
    let input =
        serde_json::to_vec(&json!({"id":"review","method":method,"arguments":arguments})).unwrap();
    let result = Box::pin(core.invoke(&input, core.next_sequence())).await;
    serde_json::from_slice(&result).unwrap()
}

async fn configured(home: &Path, groups: Value) -> Arc<Core> {
    let core = Core::new();
    let init = invoke(&core, "initClash", json!({"home-dir":home,"version":35})).await;
    assert_eq!(init["result"], true, "{init}");
    let file = home.join("local-provider.yaml");
    std::fs::write(
        &file,
        "proxies:\n - {name: seed, type: http, server: 127.0.0.1, port: 1}\n",
    )
    .unwrap();
    let yaml = serde_saphyr::to_string(&json!({
        "dns":{"enable":false},
        "proxy-providers":{(FEED):{"type":"file","path":file}},
        "proxy-groups":groups,
        "rules":["MATCH,DIRECT"]
    }))
    .unwrap();
    let path = home.join("review.yaml");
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Point {
    ReadName,
    ReadDelay,
}

struct Gate {
    point: Point,
    at_read: usize,
    calls: AtomicUsize,
    ready: SyncSender<()>,
    resume: Mutex<Receiver<()>>,
}

impl Gate {
    fn rendezvous(&self, point: Point) {
        if self.point == point && self.calls.fetch_add(1, Ordering::SeqCst) + 1 == self.at_read {
            self.ready.send(()).unwrap();
            self.resume.lock().unwrap().recv_timeout(WAIT).unwrap();
        }
    }
}

struct FixtureProxy {
    name: &'static str,
    health: ProxyHealth,
    gate: Option<Gate>,
}

impl FixtureProxy {
    fn new(name: &'static str, gate: Option<Gate>) -> Arc<Self> {
        Arc::new(Self {
            name,
            health: ProxyHealth::new(),
            gate,
        })
    }

    fn rendezvous(&self, point: Point) {
        if let Some(gate) = &self.gate {
            gate.rendezvous(point);
        }
    }
}

#[async_trait]
impl ProxyAdapter for FixtureProxy {
    fn name(&self) -> &str {
        self.rendezvous(Point::ReadName);
        self.name
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Direct
    }
    fn addr(&self) -> &str {
        "127.0.0.1:1"
    }
    fn support_udp(&self) -> bool {
        false
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    async fn dial_tcp(&self, _: &Metadata) -> Result<Box<dyn ProxyConn>> {
        Err(MeowError::NotSupported("synthetic proxy".into()))
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        Err(MeowError::NotSupported("synthetic proxy".into()))
    }
}

impl Proxy for FixtureProxy {
    fn alive(&self) -> bool {
        self.health.alive()
    }
    fn alive_for_url(&self, _: &str) -> bool {
        self.alive()
    }
    fn last_delay(&self) -> u16 {
        self.rendezvous(Point::ReadDelay);
        self.health.last_delay()
    }
    fn last_delay_for_url(&self, _: &str) -> u16 {
        self.health.last_delay()
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.health.delay_history()
    }
}

fn gate(point: Point, at_read: usize) -> (Gate, Receiver<()>, SyncSender<()>) {
    let (ready, observed) = sync_channel(0);
    let (resume, resumed) = sync_channel(0);
    (
        Gate {
            point,
            at_read,
            calls: AtomicUsize::new(0),
            ready,
            resume: Mutex::new(resumed),
        },
        observed,
        resume,
    )
}

async fn nested_health_must_survive_selection(kind: &str) {
    let home = tempfile::tempdir().unwrap();
    let core = configured(home.path(), json!([
        {"name":"inner","type":"select","proxies":["COMPATIBLE"]},
        {"name":"outer","type":kind,"proxies":["DIRECT","inner"],"use":[FEED],"url":URL,"interval":0},
    ])).await;
    let engine = core.active().unwrap();
    let nested = engine.state.tunnel.proxy("inner").unwrap();
    let child = engine.state.tunnel.proxy("COMPATIBLE").unwrap();
    let outer = engine.state.tunnel.proxy("outer").unwrap();
    let selection = outer.selection().unwrap();
    selection.force_set(Some("DIRECT"));
    let path = home.path().join("selector-cache.json");
    assert_eq!(outer.current().as_deref(), Some("DIRECT"));
    assert!(nested.alive_for_url(URL));

    let (gate, observed, resume) = gate(Point::ReadName, 2);
    let slot = Arc::clone(&engine.state.proxy_providers.get(FEED).unwrap().slot);
    *slot.write() = vec![FixtureProxy::new("filler", Some(gate))];
    let watched_slot = Arc::clone(&slot);
    let health_update = thread::spawn(move || {
        observed.recv_timeout(WAIT).unwrap();
        let slot_held = watched_slot.try_write().is_none();
        child.health().record_delay(0);
        resume.send(()).unwrap();
        slot_held
    });
    let reply = invoke(
        &core,
        "changeProxyVerified",
        json!({"group-name":"outer","proxy-name":"inner"}),
    )
    .await;
    let slot_held = health_update.join().unwrap();
    assert!(!nested.alive_for_url(URL));
    assert!(nested.health().alive());
    let actual_fixed = selection.fixed();
    let current = outer.current();
    let memo: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    println!(
        "{kind} provider read guard={slot_held} reply={reply} fixed={actual_fixed:?} current={current:?} memo={}",
        memo["outer"]
    );
    core.shutdown().await;

    assert_eq!(
        (
            reply["error"]["code"].as_str(),
            actual_fixed.as_deref(),
            memo["outer"].as_str()
        ),
        (
            Some("selection_not_applied"),
            Some("DIRECT"),
            Some("DIRECT")
        ),
        "the now-unusable group must not replace the previous pin",
    );
}

#[tokio::test]
async fn fallback_rejects_nested_member_lost_before_pin() {
    nested_health_must_survive_selection("fallback").await;
}

#[tokio::test]
async fn urltest_rejects_nested_member_lost_before_pin() {
    nested_health_must_survive_selection("url-test").await;
}

#[tokio::test]
async fn snapshot_still_contains_lookups_for_the_captured_members_during_refresh() {
    verify_refresh_listing(1, "flclash-7-after-refresh", Value::Null).await;
}

#[tokio::test]
async fn a_captured_member_remains_in_the_catalog_after_a_second_refresh() {
    verify_refresh_listing(2, "flclash-7-before-refresh", json!(17)).await;
}

async fn verify_refresh_listing(read: usize, expected: &str, delay: Value) {
    let home = tempfile::tempdir().unwrap();
    let core = configured(
        home.path(),
        json!([
            {"name":"GLOBAL","type":"select","proxies":["DIRECT"]},
            {"name":"flclash-7-watch","type":"select","use":[FEED]},
        ]),
    )
    .await;
    let engine = core.active().unwrap();
    let slot = Arc::clone(&engine.state.proxy_providers.get(FEED).unwrap().slot);
    let (gate, observed, resume) = gate(Point::ReadDelay, read);
    let old = FixtureProxy::new("flclash-7-before-refresh", Some(gate));
    old.health().record_delay(17);
    *slot.write() = vec![old];
    let publish = thread::spawn(move || {
        observed.recv_timeout(WAIT).unwrap();
        *slot
            .try_write()
            .expect("listing should already own its member snapshot") =
            vec![FixtureProxy::new("flclash-7-after-refresh", None)];
        resume.send(()).unwrap();
    });
    let reply = invoke(&core, "getProxies", Value::Null).await;
    publish.join().unwrap();
    let proxies = &reply["result"]["proxies"];
    let group = &proxies["flclash-7-watch"];
    let all = group["all"].as_array().unwrap();
    let missing: Vec<_> = all
        .iter()
        .filter_map(|name| {
            let name = name.as_str().unwrap();
            proxies.get(name).is_none().then_some(name)
        })
        .collect();
    let now_in_all = group["now"].is_null() || all.contains(&group["now"]);
    println!(
        "watch all={:?} now={} delays={} ambiguous={} missing={missing:?}",
        all, group["now"], group["memberDelays"], group["ambiguousMembers"]
    );
    core.shutdown().await;

    assert!(
        missing.is_empty() && now_in_all,
        "the Nodes adapter rejects this group payload"
    );
    assert_eq!(all.as_slice(), &[json!(expected)]);
    assert_eq!(group["memberDelays"], json!([delay]));
}

#[tokio::test]
async fn a_nested_pin_can_revisit_a_shared_provider_with_a_writer_waiting() {
    let home = tempfile::tempdir().unwrap();
    let core = configured(home.path(), json!([
        {"name":"inner","type":"select","use":[FEED]},
        {"name":"outer","type":"fallback","proxies":["DIRECT","inner"],"use":[FEED],"url":URL,"interval":0},
    ])).await;
    let engine = core.active().unwrap();
    let outer = engine.state.tunnel.proxy("outer").unwrap();
    outer.selection().unwrap().force_set(Some("DIRECT"));

    let slot = Arc::clone(&engine.state.proxy_providers.get(FEED).unwrap().slot);
    let (gate, observed, resume) = gate(Point::ReadName, 2);
    *slot.write() = vec![FixtureProxy::new("healthy-leaf", Some(gate))];
    let memo_path = home.path().join("selector-cache.json");
    let refresh = thread::spawn(move || {
        observed.recv_timeout(WAIT).unwrap();
        assert!(slot.try_write().is_none());
        let writer_slot = Arc::clone(&slot);
        let writer = thread::spawn(move || {
            let _provider = writer_slot.write();
            serde_json::from_slice::<Value>(&std::fs::read(memo_path).unwrap()).unwrap()
        });
        let deadline = Instant::now() + WAIT;
        while slot.try_read().is_some() {
            assert!(Instant::now() < deadline, "provider writer must be queued");
            thread::yield_now();
        }
        resume.send(()).unwrap();
        writer.join().unwrap()
    });
    let runtime = tokio::runtime::Handle::current();
    let service = Arc::clone(&core);
    let (reply, received) = sync_channel(0);
    let select = thread::spawn(move || {
        let selected = runtime.block_on(invoke(
            &service,
            "changeProxyVerified",
            json!({"group-name":"outer","proxy-name":"inner"}),
        ));
        reply.send(selected).unwrap();
    });
    let reply = received
        .recv_timeout(WAIT)
        .expect("verified selection should complete");
    select.join().unwrap();
    let memo = refresh.join().unwrap();
    assert_eq!(reply["result"], json!({"message":"","changed":true}));
    assert_eq!(outer.current().as_deref(), Some("inner"));
    assert_eq!(memo["outer"], "inner");
    core.shutdown().await;
}

#[tokio::test]
async fn selector_saves_before_releasing_provider_slots_and_rejects_later_ambiguity() {
    let home = tempfile::tempdir().unwrap();
    let core = configured(
        home.path(),
        json!([
            {"name":"manual","type":"select","proxies":["DIRECT"],"use":[FEED]},
        ]),
    )
    .await;
    let engine = core.active().unwrap();
    let manual = engine.state.tunnel.proxy("manual").unwrap();
    manual.selection().unwrap().force_set(Some("DIRECT"));
    let path = home.path().join("selector-cache.json");
    let (gate, observed, resume) = gate(Point::ReadName, 1);
    let same: Arc<dyn Proxy> = FixtureProxy::new("requested", None);
    let slot = Arc::clone(&engine.state.proxy_providers.get(FEED).unwrap().slot);
    *slot.write() = vec![
        FixtureProxy::new("gate", Some(gate)),
        Arc::clone(&same),
        same,
    ];
    let memo_for_writer = path.clone();
    let competing_refresh = thread::spawn(move || {
        observed.recv_timeout(WAIT).unwrap();
        let refresh_was_blocked = slot.try_write().is_none();
        resume.send(()).unwrap();
        let mut members = slot.write();
        let memo_before_refresh: Value =
            serde_json::from_slice(&std::fs::read(memo_for_writer).unwrap()).unwrap();
        members.push(FixtureProxy::new("requested", None));
        (refresh_was_blocked, memo_before_refresh)
    });
    let change = json!({"group-name":"manual", "proxy-name":"requested"});
    let selected = invoke(&core, "changeProxyVerified", change.clone()).await;
    let (refresh_was_blocked, memo_before_refresh) = competing_refresh.join().unwrap();
    assert!(refresh_was_blocked);
    assert_eq!(memo_before_refresh["manual"], "requested");
    assert_eq!(selected["result"], json!({"message":"","changed":true}));
    let before = std::fs::read(&path).unwrap();
    let rejected = invoke(&core, "changeProxyVerified", change).await;
    assert_eq!(rejected["error"]["code"], "unsupported_config");
    assert_eq!(std::fs::read(path).unwrap(), before);
    core.shutdown().await;
}
