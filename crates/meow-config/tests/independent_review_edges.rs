use async_trait::async_trait;
use meow_common::{
    AdapterType, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result,
};
use meow_config::{load_config, load_config_from_str, proxy_parser::WrappedProxy};
use meow_proxy::{
    AppRouteCandidate, AppRouteGroup, FallbackGroup, RelayGroup, RouteReason, StreamConn,
};
use std::io;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn app(proxy: &dyn Proxy) -> &AppRouteGroup {
    proxy.as_any().unwrap().downcast_ref().unwrap()
}

const PROVIDER_BODY: &str = r#"
proxies:
  - {name: HK, type: socks5, server: 127.0.0.1, port: 1081, dialer-proxy: front}
"#;

fn provider_profile(group: &str, prefix: Option<&str>, id: &str) -> String {
    let prefix = prefix.map_or_else(String::new, |prefix| {
        format!(", source-name-prefix: '{prefix}'")
    });
    format!(
        r#"
strict: true
dns: {{enable: false}}
proxies:
  - {{name: front, type: socks5, server: 127.0.0.1, port: 1080}}
  - {{name: flclash-70-front, type: socks5, server: 127.0.0.1, port: 1082}}
proxy-providers:
  flclash-70-feed:
    type: file
    path: ./nodes.yaml
    override: {{additional-prefix: flclash-70-}}
proxy-groups:
  - {{name: {group}, type: select, use: [flclash-70-feed]{prefix}}}
  - name: Application
    type: app-route
    proxies: [{group}]
    app-route-source-ids: {{{group}: '{id}'}}
    node-name-contains: {{{group}: HK}}
rules: ['MATCH,Application']
"#
    )
}

#[tokio::test]
async fn single_source_provider_prefix_is_literal_when_group_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let nodes = tmp.path().join("nodes.yaml");
    let profile = tmp.path().join("profile.yaml");
    std::fs::write(&nodes, PROVIDER_BODY).unwrap();
    std::fs::write(&profile, provider_profile("Auto", Some(""), "0001")).unwrap();
    let built = load_config(profile.to_str().unwrap()).await.unwrap();
    let assert_native_chain = || {
        let plan = built.proxies["Application"]
            .prepare_connection(&Metadata::default())
            .unwrap();
        let chain = plan.prepared_chain().unwrap();
        assert_eq!(
            chain.iter().map(AsRef::as_ref).collect::<Vec<&str>>(),
            ["flclash-70-HK", "front", "Auto", "Application"],
        );
    };
    assert_native_chain();
    std::fs::write(nodes, PROVIDER_BODY.replace("1081", "1084")).unwrap();
    built.proxy_providers["flclash-70-feed"]
        .refresh()
        .await
        .unwrap();
    assert_native_chain();
}

#[tokio::test]
async fn provider_rebuild_replaces_a_changed_scope_with_the_same_definition() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("nodes.yaml"), PROVIDER_BODY).unwrap();
    let profile = tmp.path().join("profile.yaml");
    std::fs::write(&profile, provider_profile("flclash-70-Auto", None, "70")).unwrap();
    let prior = load_config(profile.to_str().unwrap()).await.unwrap();
    let old_plan = prior.proxies["Application"]
        .prepare_connection(&Metadata::default())
        .unwrap();
    assert_eq!(
        old_plan.prepared_chain().unwrap()[1].as_ref(),
        "flclash-70-front"
    );

    let raw = meow_config::parse_raw_yaml(&provider_profile("Auto", Some(""), "0001")).unwrap();
    let cache = tmp.path().to_path_buf();
    let providers = prior.proxy_providers.clone();
    let registry = prior.provider_dialer_registry.clone();
    let selection = Arc::clone(&prior.selection);
    let dns_cell = Arc::clone(&prior.provider_dns_cell);
    let next = tokio::task::spawn_blocking(move || {
        meow_config::rebuild_from_raw_runtime(
            &raw,
            None,
            &providers,
            Some(&cache),
            &registry,
            &selection,
            &dns_cell,
        )
    })
    .await
    .unwrap()
    .unwrap();
    let plan = next.proxies["Application"]
        .prepare_connection(&Metadata::default())
        .unwrap();
    assert_eq!(plan.prepared_chain().unwrap()[1].as_ref(), "front");
    assert_eq!(
        old_plan.prepared_chain().unwrap()[1].as_ref(),
        "flclash-70-front"
    );
}

struct RelayPeer {
    name: &'static str,
    dials: Arc<AtomicUsize>,
    timeout: bool,
    health: ProxyHealth,
}

#[async_trait]
impl ProxyAdapter for RelayPeer {
    fn name(&self) -> &str {
        self.name
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Socks5
    }
    fn addr(&self) -> &str {
        "127.0.0.1:1080"
    }
    fn support_udp(&self) -> bool {
        false
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }

    async fn dial_tcp(&self, _: &Metadata) -> Result<Box<dyn ProxyConn>> {
        self.dials.fetch_add(1, Ordering::Relaxed);
        if self.timeout {
            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
        }
        let (client, mut peer) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let mut buf = [0; 1024];
            if peer.read(&mut buf).await.is_ok() {
                let _ = peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
            }
        });
        Ok(Box::new(StreamConn(Box::new(client))))
    }

    async fn connect_over(
        &self,
        stream: Box<dyn ProxyConn>,
        _: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        Ok(stream)
    }

    async fn dial_udp(&self, _: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        Err(meow_common::MeowError::UdpNotSupported)
    }
}

fn peer(name: &'static str, timeout: bool) -> (Arc<dyn Proxy>, Arc<AtomicUsize>) {
    let dials = Arc::new(AtomicUsize::new(0));
    let proxy = WrappedProxy::new(Box::new(RelayPeer {
        name,
        dials: Arc::clone(&dials),
        timeout,
        health: ProxyHealth::new(),
    }));
    (Arc::new(proxy), dials)
}

#[tokio::test]
async fn nested_relay_can_recover_via_a_healthy_transit_fallback() {
    let builtins = meow_config::rebuild_from_raw(&Default::default()).unwrap();
    let (front_a, a_dials) = peer("Front-A", true);
    let (front_b, b_dials) = peer("Front-B", false);
    let transit = Arc::new(FallbackGroup::new("transit", vec![front_a, front_b]));
    let nested = Arc::new(RelayGroup::new("inner", vec![transit, peer("HK", false).0]));
    let relay = Arc::new(RelayGroup::new(
        "outer",
        vec![nested, Arc::clone(&builtins.proxies["DIRECT"])],
    ));
    let route = AppRouteGroup::new(
        "Application",
        vec![AppRouteCandidate::new(relay, "HK")],
        Arc::clone(&builtins.proxies["REJECT"]),
        "http://probe.test/204".into(),
        "204".into(),
        Default::default(),
    );
    let meta = Metadata::default();
    assert_eq!(route.snapshot(&meta).selected_node.as_deref(), Some("HK"));

    let mut sweeps = Vec::new();
    for _ in 0..3 {
        sweeps.push(route.probe(Duration::from_millis(250)).await);
    }
    let snapshot = route.snapshot(&meta);
    let plan = route.prepare_connection(&meta).unwrap();
    let a = a_dials.load(Ordering::Relaxed);
    let b = b_dials.load(Ordering::Relaxed);
    assert_eq!(
        snapshot.reason,
        RouteReason::Selected,
        "three sweeps {sweeps:?}; front A dials {a}, front B dials {b}; plan {:?}",
        plan.prepared_chain(),
    );
    assert_eq!(snapshot.selected_node.as_deref(), Some("HK"));
    assert!(plan
        .prepared_chain()
        .unwrap()
        .iter()
        .any(|name| name.as_ref() == "Front-B"));
    assert_eq!(sweeps, vec![(1, 2); 3]);
    assert_eq!((a, b), (3, 3), "preparing a connection performs no dial");
    let _flow = plan.dial_tcp(&meta).await.unwrap();
    assert_eq!(a_dials.load(Ordering::Relaxed), a);
    assert_eq!(b_dials.load(Ordering::Relaxed), b + 1);
}

fn probe_profile(
    port: u16,
    id: &str,
    global_timeout: u64,
    override_timeout: Option<u64>,
) -> String {
    let timeout = override_timeout
        .map(|ms| format!("    timeout: {ms}\n"))
        .unwrap_or_default();
    format!(
        r#"
strict: true
delay-test-timeout: {global_timeout}
dns: {{enable: false}}
proxies:
  - {{name: HK, type: socks5, server: 127.0.0.1, port: {port}}}
proxy-groups:
  - {{name: Auto, type: select, proxies: [HK], source-name-prefix: ''}}
  - name: Application
    type: app-route
    proxies: [Auto]
    app-route-source-ids: {{Auto: '{id}'}}
    url: 'http://127.0.0.1:9/'
{timeout}rules: ['MATCH,Application']
"#
    )
}

#[tokio::test]
async fn adding_explicit_timeout_clears_a_different_probe_observation() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let prior = load_config_from_str(&probe_profile(port, "0001", 1000, None))
        .await
        .unwrap();
    let replacement = load_config_from_str(&probe_profile(port, "0001", 1000, Some(1000)))
        .await
        .unwrap();
    let prior = app(prior.proxies["Application"].as_ref());
    let next = app(replacement.proxies["Application"].as_ref());
    for _ in 0..3 {
        assert_eq!(prior.probe(Duration::from_millis(35)).await, (0, 1));
    }
    assert_eq!(
        prior.snapshot(&Metadata::default()).reason,
        RouteReason::Unhealthy
    );
    next.install_handoff(prior, next.prepare_handoff(prior));
    assert_eq!(
        next.snapshot(&Metadata::default()).reason,
        RouteReason::Selected
    );
}

#[tokio::test]
async fn same_numeric_spellings_keep_distinct_health_identities() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let prior = load_config_from_str(&probe_profile(port, "0001", 35, None))
        .await
        .unwrap();
    let same = load_config_from_str(&probe_profile(port, "0001", 35, None))
        .await
        .unwrap();
    let different = load_config_from_str(&probe_profile(port, "1", 35, None))
        .await
        .unwrap();
    let prior = app(prior.proxies["Application"].as_ref());
    let same_route = app(same.proxies["Application"].as_ref());
    let different_route = app(different.proxies["Application"].as_ref());
    for _ in 0..3 {
        assert_eq!(prior.probe(Duration::from_millis(35)).await, (0, 1));
    }
    assert_eq!(
        prior.snapshot(&Metadata::default()).reason,
        RouteReason::Unhealthy
    );
    same_route.install_handoff(prior, same_route.prepare_handoff(prior));
    different_route.install_handoff(prior, different_route.prepare_handoff(prior));
    assert_eq!(
        same_route.snapshot(&Metadata::default()).reason,
        RouteReason::Unhealthy
    );
    assert_eq!(
        different_route.snapshot(&Metadata::default()).reason,
        RouteReason::Selected
    );
}
