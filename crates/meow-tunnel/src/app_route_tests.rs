use crate::{route_inbound_tcp, Tunnel};
use async_trait::async_trait;
use meow_common::{
    AdapterType, DelayHistory, Metadata, Network, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
use meow_proxy::{
    AppRouteCandidate, AppRouteGroup, LbStrategy, LoadBalanceGroup, RouteReason, SelectorGroup,
    StreamConn,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout, Duration};

fn tunnel() -> Tunnel {
    Tunnel::new(Arc::new(meow_dns::Resolver::new(
        vec![],
        vec![],
        meow_common::DnsMode::Normal,
        meow_trie::DomainTrie::new(),
        true,
        false,
    )))
}

struct Peer {
    name: &'static str,
    health: ProxyHealth,
    probes: AtomicUsize,
    probe_status: AtomicUsize,
    refuse_traffic: AtomicBool,
    udp_requires_ip: bool,
}

impl Peer {
    fn new(name: &'static str) -> Arc<Self> {
        Arc::new(Self {
            name,
            health: ProxyHealth::new(),
            probes: AtomicUsize::new(0),
            probe_status: AtomicUsize::new(204),
            refuse_traffic: AtomicBool::new(false),
            udp_requires_ip: false,
        })
    }
}

struct Packet(u8);

#[async_trait]
impl ProxyPacketConn for Packet {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        buf[0] = self.0;
        Ok((1, self.local_addr()?))
    }

    async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
        Ok(buf.len())
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 4000)))
    }

    fn close(&self) -> Result<()> {
        Ok(())
    }
}

#[async_trait]
impl ProxyAdapter for Peer {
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
        true
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let (client, mut server) = tokio::io::duplex(128);
        if metadata.is_internal() {
            self.probes.fetch_add(1, Ordering::SeqCst);
            if metadata.host == "timeout.fixture.test" {
                return std::future::pending().await;
            }
            let status = self.probe_status.load(Ordering::SeqCst);
            if status == 0 {
                return Err(
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "fixture timeout").into(),
                );
            }
            let response = format!("HTTP/1.1 {status} Fixture\r\n\r\n");
            tokio::spawn(async move {
                let mut request = [0; 128];
                let _ = server.read(&mut request).await;
                let _ = server.write_all(response.as_bytes()).await;
            });
        } else {
            if self.refuse_traffic.load(Ordering::SeqCst) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "fixture refused",
                )
                .into());
            }
            let marker = self.name.as_bytes()[0];
            tokio::spawn(async move {
                while server.read_u8().await.is_ok() {
                    if server.write_u8(marker).await.is_err() {
                        break;
                    }
                }
            });
        }
        Ok(Box::new(StreamConn(Box::new(client))))
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if self.udp_requires_ip && metadata.domain_udp_target().is_some() {
            return Err(meow_common::MeowError::NotSupported(
                "literal-only UDP peer".into(),
            ));
        }
        if self.refuse_traffic.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "fixture refused",
            )
            .into());
        }
        Ok(Box::new(Packet(self.name.as_bytes()[0])))
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Proxy for Peer {
    fn alive(&self) -> bool {
        self.health.alive()
    }

    fn alive_for_url(&self, _url: &str) -> bool {
        self.alive()
    }

    fn last_delay(&self) -> u16 {
        self.health.last_delay()
    }

    fn last_delay_for_url(&self, _url: &str) -> u16 {
        self.last_delay()
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.health.delay_history()
    }
}

fn route(name: &str, group: Arc<dyn Proxy>, url: &str) -> Arc<AppRouteGroup> {
    let builtins = meow_config::rebuild_from_raw(&Default::default()).unwrap();
    Arc::new(AppRouteGroup::new(
        name,
        vec![AppRouteCandidate::new(group, "node")],
        Arc::clone(&builtins.proxies["REJECT"]),
        url.into(),
        "204".into(),
        Default::default(),
    ))
}

fn meta(network: Network) -> Metadata {
    Metadata {
        network,
        dst_ip: Some("127.0.0.1".parse().unwrap()),
        dst_port: 1024,
        ..Default::default()
    }
}

#[tokio::test]
async fn app_route_udp_literal_retry_keeps_the_first_round_robin_member() {
    let make_peer = |name| {
        Arc::new(Peer {
            udp_requires_ip: true,
            ..Arc::try_unwrap(Peer::new(name)).ok().unwrap()
        }) as Arc<dyn Proxy>
    };
    let source = Arc::new(LoadBalanceGroup::new(
        "source",
        vec![make_peer("A-node"), make_peer("B-node")],
        LbStrategy::RoundRobin,
    ));
    let app_route = route("app-route", source, "http://fixture.test/204");
    let selector = Arc::new(SelectorGroup::new("policy", vec![app_route]));
    let mut hosts = meow_trie::DomainTrie::new();
    hosts.insert(
        "retry.fixture.test",
        meow_dns::HostEntry::Addresses(vec!["127.0.0.1".parse().unwrap()]),
    );
    let tunnel = Tunnel::new(Arc::new(meow_dns::Resolver::new(
        vec![],
        vec![],
        meow_common::DnsMode::Normal,
        hosts,
        true,
        false,
    )));
    tunnel.update_routing(
        [("policy".into(), selector as Arc<dyn Proxy>)].into(),
        vec![Box::new(meow_rules::final_rule::FinalRule::new("policy"))],
        Default::default(),
        Default::default(),
    );
    let inner = tunnel.inner();
    let view = inner.routing_view();
    for expected in *b"AB" {
        let mut metadata = Metadata {
            network: Network::Udp,
            host: "retry.fixture.test".into(),
            dst_port: 4000,
            ..Default::default()
        };
        let target = inner
            .resolve_proxy_lazy_on(&view, &mut metadata)
            .await
            .unwrap();
        let conn = inner
            .dial_routed_udp_with_literal_retry(&target, &mut metadata, &view.resolver)
            .await
            .unwrap();
        let mut reply = [0];
        assert_eq!(conn.read_packet(&mut reply).await.unwrap().0, 1);
        assert_eq!(reply, [expected]);
    }
}

#[tokio::test(start_paused = true)]
async fn app_route_probe_results_are_isolated_and_timeout_threshold_matches_legacy() {
    let tunnel = tunnel();
    let node = Peer::new("A-node");
    let ordinary: Arc<dyn Proxy> = Arc::new(SelectorGroup::new(
        "source",
        vec![Arc::<Peer>::clone(&node)],
    ));
    let timeout_url = "http://timeout.fixture.test/204";
    let success_url = "http://success.fixture.test/204";
    let failing = route("failing", Arc::clone(&ordinary), timeout_url);
    let succeeding = route("succeeding", Arc::clone(&ordinary), success_url);
    let reason = |route: &AppRouteGroup| route.snapshot(&meta(Network::Tcp)).reason;
    assert_eq!(reason(&failing), RouteReason::Selected);

    tunnel.update_routing(
        [
            (
                failing.name().into(),
                Arc::clone(&failing) as Arc<dyn Proxy>,
            ),
            (
                succeeding.name().into(),
                Arc::<AppRouteGroup>::clone(&succeeding),
            ),
            (ordinary.name().into(), ordinary),
        ]
        .into(),
        vec![],
        Default::default(),
        Default::default(),
    );
    let spec = |route: &AppRouteGroup, url: &str| meow_common::HealthCheckSpec {
        group_name: route.name().into(),
        url: url.into(),
        chain_url: None,
        interval_secs: 1,
        timeout_ms: 50,
        lazy: false,
    };
    tunnel.reconcile_health_checks(&[spec(&failing, timeout_url)]);
    sleep(Duration::from_millis(200)).await;
    assert_eq!(node.probes.load(Ordering::SeqCst), 1);
    assert!(node.alive(), "application probe rewrote ordinary health");
    assert!(node.delay_history().is_empty());
    assert_eq!(
        reason(&failing),
        RouteReason::Selected,
        "one timeout is insufficient"
    );
    assert_eq!(reason(&succeeding), RouteReason::Selected);

    sleep(Duration::from_secs(2)).await;
    assert_eq!(node.probes.load(Ordering::SeqCst), 3);
    assert_eq!(reason(&failing), RouteReason::Unhealthy);
    assert_eq!(reason(&succeeding), RouteReason::Selected);
    node.health().record_delay(0);
    tunnel.reconcile_health_checks(&[spec(&succeeding, success_url)]);
    sleep(Duration::from_millis(200)).await;
    assert!(
        !node.alive(),
        "successful application probe revived ordinary health"
    );
    assert_eq!(node.delay_history().len(), 1);
    assert_eq!(reason(&failing), RouteReason::Unhealthy);
    assert_eq!(reason(&succeeding), RouteReason::Selected);
}

#[tokio::test]
async fn app_route_dial_failures_leave_shared_node_and_other_route_health_alone() {
    let node = Peer::new("A-node");
    let source: Arc<dyn Proxy> = Arc::new(SelectorGroup::new(
        "source",
        vec![Arc::<Peer>::clone(&node)],
    ));
    let a = route("app-a", Arc::clone(&source), "http://127.0.0.1/204");
    let b = route("app-b", source, "http://127.0.0.1/204");
    let tcp = meta(Network::Tcp);
    node.refuse_traffic.store(true, Ordering::SeqCst);
    for _ in 0..6 {
        assert!(a.dial_tcp(&tcp).await.is_err());
        assert!(node.alive(), "application dial rewrote ordinary health");
        assert!(a.dial_udp(&meta(Network::Udp)).await.is_err());
    }
    assert!(node.alive());
    assert!(node.delay_history().is_empty());
    assert_eq!(b.snapshot(&tcp).reason, RouteReason::Selected);
    node.refuse_traffic.store(false, Ordering::SeqCst);
    let mut stream = b.dial_tcp(&tcp).await.unwrap();
    stream.write_u8(0).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'A');
}

#[tokio::test]
async fn app_route_status_rejection_breaks_timeout_streak_and_only_success_revives() {
    let node = Peer::new("A-node");
    let source = Arc::new(SelectorGroup::new(
        "source",
        vec![Arc::<Peer>::clone(&node)],
    ));
    let app = route("application", source, "http://success.fixture.test/204");
    let reason = || app.snapshot(&meta(Network::Tcp)).reason;
    let probe = || app.probe(Duration::from_millis(250));

    node.probe_status.store(0, Ordering::SeqCst);
    for _ in 0..2 {
        assert_eq!(probe().await, (0, 1));
    }
    node.probe_status.store(200, Ordering::SeqCst);
    assert_eq!(probe().await, (0, 1), "route requires status 204");
    node.probe_status.store(0, Ordering::SeqCst);
    for _ in 0..2 {
        assert_eq!(probe().await, (0, 1));
    }
    assert_eq!(reason(), RouteReason::Selected);
    assert_eq!(probe().await, (0, 1));
    assert_eq!(reason(), RouteReason::Unhealthy);

    node.probe_status.store(200, Ordering::SeqCst);
    assert_eq!(probe().await, (0, 1));
    assert_eq!(reason(), RouteReason::Unhealthy);
    node.probe_status.store(204, Ordering::SeqCst);
    assert_eq!(probe().await, (1, 1));
    assert_eq!(reason(), RouteReason::Selected);
    assert!(node.delay_history().is_empty());
}

#[tokio::test]
async fn app_route_equivalent_config_rebuild_keeps_the_sticky_source() {
    let yaml = "
dns: {enable: false}
proxies:
  - {name: flclash-12-node, type: socks5, server: 127.0.0.1, port: 1080, udp: true}
  - {name: flclash-32-node, type: socks5, server: 127.0.0.1, port: 1081, udp: true}
proxy-groups:
  - {name: flclash-12-source, type: select, proxies: [flclash-12-node], disable-udp: true}
  - {name: flclash-32-source, type: select, proxies: [flclash-32-node]}
  - {name: application, type: app-route, proxies: [flclash-12-source, flclash-32-source], interval: 0}
rules: ['MATCH,application']
";
    let raw = serde_saphyr::from_str(yaml).unwrap();
    let tunnel = tunnel();
    let initial = meow_config::rebuild_from_raw(&raw).unwrap();
    let route = Arc::clone(&initial.proxies["application"]);
    tunnel.update_routing(
        initial.proxies,
        initial.rules,
        initial.sub_rules,
        initial.dialer_registry,
    );
    let selected = |proxy: &Arc<dyn Proxy>| {
        proxy
            .unwrap_proxy(&meta(Network::Tcp), false)
            .unwrap()
            .name()
            .to_owned()
    };
    assert_eq!(selected(&route), "flclash-12-node");
    assert_eq!(
        route
            .unwrap_proxy(&meta(Network::Udp), true)
            .unwrap()
            .name(),
        "flclash-32-node"
    );
    assert_eq!(selected(&route), "flclash-32-node");

    let rebuilt = meow_config::rebuild_from_raw(&raw).unwrap();
    let new = Arc::clone(&rebuilt.proxies["application"]);
    tunnel.reload_routing(
        rebuilt.proxies,
        rebuilt.rules,
        rebuilt.sub_rules,
        None,
        rebuilt.dialer_registry,
    );
    assert_eq!(selected(&new), "flclash-32-node");
}

async fn stalled_socks_probe_peer() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let received = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        while let Ok((mut peer, _)) = listener.accept().await {
            let received = Arc::clone(&received);
            tokio::spawn(async move {
                assert_eq!(peer.read_u8().await.unwrap(), 5);
                let methods = usize::from(peer.read_u8().await.unwrap());
                let mut offered = vec![0; methods];
                peer.read_exact(&mut offered).await.unwrap();
                assert!(offered.contains(&0));
                peer.write_all(&[5, 0]).await.unwrap();
                assert_eq!(peer.read_u8().await.unwrap(), 5);
                assert_eq!(peer.read_u8().await.unwrap(), 1);
                assert_eq!(peer.read_u8().await.unwrap(), 0);
                let addr_len = match peer.read_u8().await.unwrap() {
                    1 => 4,
                    3 => usize::from(peer.read_u8().await.unwrap()),
                    4 => 16,
                    kind => panic!("unexpected SOCKS address kind {kind}"),
                };
                peer.read_exact(&mut vec![0; addr_len + 2]).await.unwrap();
                peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                    .await
                    .unwrap();
                let mut request = [0; 512];
                let n = peer.read(&mut request).await.unwrap();
                assert!(request[..n].starts_with(b"GET /204 "));
                received.fetch_add(1, Ordering::SeqCst);
                let _ = peer.read_to_end(&mut Vec::new()).await;
            });
        }
    });
    (port, hits, task)
}

#[tokio::test]
async fn app_route_provider_refresh_and_config_rebuild_carry_only_matching_probe_decisions() {
    let (port, hits, peer) = stalled_socks_probe_peer().await;
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path().join("profile.yaml");
    let payload = temp.path().join("nodes.yaml");
    let yaml = "
strict: true
dns: {enable: false}
proxy-providers:
  flclash-12-pool:
    type: file
    path: ./nodes.yaml
    override: {additional-prefix: flclash-12-}
proxy-groups:
  - {name: flclash-12-source, type: select, use: [flclash-12-pool]}
  - {name: application, type: app-route, proxies: [flclash-12-source], url: 'http://127.0.0.1/204', expected-status: 204}
rules: ['MATCH,application']
";
    let original = format!(
        "proxies: [{{name: node, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}]"
    );
    let equivalent = format!(
        "proxies: [{{udp: true, port: {port}, server: 127.0.0.1, type: socks5, name: node}}]"
    );
    std::fs::write(&profile, yaml).unwrap();
    std::fs::write(&payload, &original).unwrap();
    let tunnel = tunnel();

    async fn install(
        tunnel: &Tunnel,
        profile: &std::path::Path,
    ) -> (
        Arc<dyn Proxy>,
        Arc<meow_config::proxy_provider::ProxyProvider>,
    ) {
        let config = meow_config::load_config(profile.to_str().unwrap())
            .await
            .unwrap();
        let provider = Arc::clone(&config.proxy_providers["flclash-12-pool"]);
        let route = Arc::clone(&config.proxies["application"]);
        tunnel.update_routing(
            config.proxies,
            config.rules,
            config.sub_rules,
            config.dialer_registry,
        );
        (route, provider)
    }
    let selected = |route: &Arc<dyn Proxy>| {
        route
            .unwrap_proxy(&meta(Network::Tcp), false)
            .unwrap()
            .name()
            .to_owned()
    };
    let (initial, provider) = install(&tunnel, &profile).await;
    let spec = meow_common::HealthCheckSpec {
        group_name: "application".into(),
        url: "http://127.0.0.1/204".into(),
        chain_url: None,
        interval_secs: 1,
        timeout_ms: 250,
        lazy: false,
    };
    async fn exclude(
        tunnel: &Tunnel,
        route: &Arc<dyn Proxy>,
        spec: &meow_common::HealthCheckSpec,
        hits: &AtomicUsize,
    ) {
        let before = hits.load(Ordering::SeqCst);
        tunnel.reconcile_health_checks(std::slice::from_ref(spec));
        timeout(Duration::from_secs(6), async {
            while hits.load(Ordering::SeqCst) < before + 3
                || route
                    .unwrap_proxy(&meta(Network::Tcp), false)
                    .unwrap()
                    .name()
                    != "REJECT"
            {
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        tunnel.reconcile_health_checks(&[]);
    }
    exclude(&tunnel, &initial, &spec, &hits).await;
    let node_before = Arc::clone(&provider.slot.read()[0]);

    std::fs::write(&payload, &equivalent).unwrap();
    provider.refresh().await.unwrap();
    assert!(!Arc::ptr_eq(&node_before, &provider.slot.read()[0]));
    assert_eq!(
        selected(&initial),
        "REJECT",
        "equivalent refresh lost exclusion"
    );

    let (rebuilt, current) = install(&tunnel, &profile).await;
    assert_eq!(
        selected(&rebuilt),
        "REJECT",
        "equivalent rebuild lost exclusion"
    );

    std::fs::write(&payload, equivalent.replace("udp: true", "udp: false")).unwrap();
    current.refresh().await.unwrap();
    assert_eq!(
        selected(&rebuilt),
        "flclash-12-node",
        "changed settings reused exclusion"
    );
    std::fs::write(&payload, &original).unwrap();
    current.refresh().await.unwrap();
    assert_eq!(
        selected(&rebuilt),
        "flclash-12-node",
        "reverted settings resurrected an old decision"
    );

    exclude(&tunnel, &rebuilt, &spec, &hits).await;
    std::fs::write(
        &profile,
        yaml.replace("expected-status: 204", "expected-status: 200"),
    )
    .unwrap();
    let (route, provider) = install(&tunnel, &profile).await;
    assert_eq!(
        selected(&route),
        "flclash-12-node",
        "changed policy reused exclusion"
    );
    exclude(&tunnel, &route, &spec, &hits).await;
    std::fs::write(&payload, "proxies: []").unwrap();
    provider.refresh().await.unwrap();
    std::fs::write(&payload, &original).unwrap();
    provider.refresh().await.unwrap();
    assert_eq!(
        selected(&route),
        "flclash-12-node",
        "removed node resurrected an old decision"
    );
    peer.abort();
}

struct RefreshDuringRead {
    nodes: [Arc<dyn Proxy>; 2],
    reads: AtomicUsize,
    health: ProxyHealth,
}

#[async_trait]
impl ProxyAdapter for RefreshDuringRead {
    fn name(&self) -> &str {
        "live-source"
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Selector
    }

    fn addr(&self) -> &str {
        ""
    }

    fn support_udp(&self) -> bool {
        true
    }

    async fn dial_tcp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        unreachable!("the app route should dial the selected leaf")
    }

    async fn dial_udp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        unreachable!("the app route should dial the selected leaf")
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Proxy for RefreshDuringRead {
    fn alive(&self) -> bool {
        true
    }

    fn alive_for_url(&self, _url: &str) -> bool {
        true
    }

    fn last_delay(&self) -> u16 {
        0
    }

    fn last_delay_for_url(&self, _url: &str) -> u16 {
        0
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        vec![]
    }

    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        let read = self.reads.fetch_add(1, Ordering::SeqCst);
        let selected = read % 2;
        self.nodes[selected].health().set_alive(true);
        self.nodes[1 - selected].health().set_alive(false);
        Some(vec![Arc::clone(&self.nodes[selected])])
    }
}

#[tokio::test]
async fn app_route_raced_refresh_keeps_tcp_telemetry_and_open_flow_on_the_dialed_leaf() {
    let tunnel = tunnel();
    let source = Arc::new(RefreshDuringRead {
        nodes: [Peer::new("A-node"), Peer::new("B-node")],
        reads: AtomicUsize::new(0),
        health: ProxyHealth::new(),
    });
    let app = route(
        "application",
        Arc::<RefreshDuringRead>::clone(&source),
        "http://127.0.0.1/204",
    );
    tunnel.update_routing(
        [("application".into(), app as Arc<dyn Proxy>)].into(),
        vec![Box::new(meow_rules::final_rule::FinalRule::new(
            "application",
        ))],
        Default::default(),
        Default::default(),
    );
    source.reads.store(0, Ordering::SeqCst);

    let open = || {
        let (client, mut inbound) = tokio::io::duplex(16);
        let inner = Arc::clone(tunnel.inner());
        let task = tokio::spawn(async move {
            route_inbound_tcp(&inner, &mut inbound, meta(Network::Tcp), &[]).await;
        });
        (client, task)
    };
    async fn marker(stream: &mut tokio::io::DuplexStream) -> u8 {
        stream.write_u8(0).await.unwrap();
        timeout(Duration::from_secs(2), stream.read_u8())
            .await
            .unwrap()
            .unwrap()
    }
    let (mut first, first_task) = open();
    let first_exit = marker(&mut first).await;
    let connections = tunnel.statistics().active_connections();
    assert_eq!(connections.len(), 1);
    assert_eq!(
        connections[0].chains[0].as_bytes()[0],
        first_exit,
        "chain names a different node than the dial"
    );
    assert_eq!(connections[0].chains[1].as_ref(), "live-source");
    assert_eq!(connections[0].chains[2].as_ref(), "application");
    assert_eq!(source.reads.load(Ordering::SeqCst), 1);

    let (mut second, second_task) = open();
    assert_ne!(first_exit, marker(&mut second).await);
    assert_eq!(first_exit, marker(&mut first).await);
    drop((first, second));
    first_task.await.unwrap();
    second_task.await.unwrap();
}

#[tokio::test]
async fn app_route_raced_refresh_keeps_udp_counters_and_open_flow_on_the_dialed_leaf() {
    let tunnel = tunnel();
    let source = Arc::new(RefreshDuringRead {
        nodes: [Peer::new("A-node"), Peer::new("B-node")],
        reads: AtomicUsize::new(0),
        health: ProxyHealth::new(),
    });
    let app = route(
        "application",
        Arc::<RefreshDuringRead>::clone(&source),
        "http://127.0.0.1/204",
    );
    tunnel.update_routing(
        [("application".into(), app as Arc<dyn Proxy>)].into(),
        vec![Box::new(meow_rules::final_rule::FinalRule::new(
            "application",
        ))],
        Default::default(),
        Default::default(),
    );
    source.reads.store(0, Ordering::SeqCst);
    let metadata = meta(Network::Udp);
    let target = tunnel.inner().resolve_proxy(&metadata).await.unwrap();
    let conn = tunnel
        .inner()
        .dial_udp(target.adapter.as_ref(), &metadata)
        .await
        .unwrap();
    let mut marker = [0];
    conn.read_packet(&mut marker).await.unwrap();
    let name = if marker == *b"A" { "A-node" } else { "B-node" };
    assert_eq!(
        tunnel.statistics().proxy_traffic().get(name),
        Some(&(0, 1)),
        "counters name a different node than the dial"
    );
    assert_eq!(source.reads.load(Ordering::SeqCst), 1);
    let next = tunnel.inner().resolve_proxy(&metadata).await.unwrap();
    let next_conn = tunnel
        .inner()
        .dial_udp(next.adapter.as_ref(), &metadata)
        .await
        .unwrap();
    let mut next_marker = [0];
    next_conn.read_packet(&mut next_marker).await.unwrap();
    assert_ne!(marker, next_marker);
    conn.read_packet(&mut next_marker).await.unwrap();
    assert_eq!(marker, next_marker);
}
