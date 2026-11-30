use async_trait::async_trait;
use meow_common::{
    AdapterType, Metadata, Network, Proxy, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn,
    Result,
};
use meow_config::proxy_parser::{parse_proxy_group, WrappedProxy};
use meow_proxy::{
    AppRouteCandidate, AppRouteGroup, FallbackGroup, LbStrategy, LoadBalanceGroup, RelayGroup,
    RouteReason, SelectorGroup, StreamConn,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const APP: &str = "

name: application
type: app-route
hidden: true
interval: 0
empty-fallback: REJECT
proxies: [flclash-12-Shared, flclash-32-Shared]
node-name-contains:
  flclash-12-Shared: ' HK '
  flclash-32-Shared: Tokyo
";

struct Peer {
    name: &'static str,
    marker: u8,
    health: ProxyHealth,
    probe_healthy: Arc<AtomicBool>,
}

struct PacketPeer(u8);

#[async_trait]
impl ProxyPacketConn for PacketPeer {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        buf[0] = self.0;
        Ok((1, self.local_addr()?))
    }

    async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
        Ok(buf.len())
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 3000 + u16::from(self.0))))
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
        if metadata.is_internal() {
            if !self.probe_healthy.load(Ordering::Relaxed) {
                return std::future::pending().await;
            }
            let (client, mut server) = tokio::io::duplex(512);
            tokio::spawn(async move {
                let mut request = [0; 512];
                if server.read(&mut request).await.is_ok() {
                    let _ = server.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                }
            });
            return Ok(Box::new(StreamConn(Box::new(client))));
        }
        let (client, mut server) = tokio::io::duplex(8);
        let marker = self.marker;
        tokio::spawn(async move {
            while server.read_u8().await.is_ok() {
                if server.write_u8(marker).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(StreamConn(Box::new(client))))
    }

    async fn dial_udp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        Ok(Box::new(PacketPeer(self.marker)))
    }

    async fn connect_over(
        &self,
        mut stream: Box<dyn ProxyConn>,
        _metadata: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        let marker = tcp_marker(stream.as_mut()).await;
        assert_eq!(marker, b'F', "the relay must open its front hop first");
        let (client, mut server) = tokio::io::duplex(8);
        let exit_marker = self.marker;
        tokio::spawn(async move {
            while server.read_u8().await.is_ok() {
                if server.write_u8(exit_marker).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(StreamConn(Box::new(client))))
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

fn peer(name: &'static str, marker: u8) -> Arc<dyn Proxy> {
    peer_with_probe(name, marker).0
}

fn peer_with_probe(name: &'static str, marker: u8) -> (Arc<dyn Proxy>, Arc<AtomicBool>) {
    let probe_healthy = Arc::new(AtomicBool::new(true));
    let node = Arc::new(WrappedProxy::new(Box::new(Peer {
        name,
        marker,
        health: ProxyHealth::new(),
        probe_healthy: Arc::clone(&probe_healthy),
    })));
    (node, probe_healthy)
}

async fn tcp_marker(flow: &mut dyn ProxyConn) -> u8 {
    flow.write_u8(0).await.unwrap();
    flow.read_u8().await.unwrap()
}

async fn udp_marker(flow: &dyn ProxyPacketConn) -> u8 {
    let mut buf = [0];
    assert_eq!(flow.read_packet(&mut buf).await.unwrap().0, 1);
    buf[0]
}

fn app_route(route: &dyn Proxy) -> &AppRouteGroup {
    route.as_any().unwrap().downcast_ref().unwrap()
}

async fn probe(route: &AppRouteGroup, rounds: usize) {
    for _ in 0..rounds {
        route.probe(Duration::from_millis(50)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn failover_keeps_open_flow() {
    let (a, a_probe) = peer_with_probe("flclash-12-HK", b'A');
    let (b, b_probe) = peer_with_probe("flclash-32-Tokyo", b'B');
    let a_group: Arc<dyn Proxy> = Arc::new(SelectorGroup::new(
        "flclash-12-Shared",
        vec![peer("flclash-12-Tokyo", b'X'), Arc::clone(&a)],
    ));
    let b_group: Arc<dyn Proxy> = Arc::new(SelectorGroup::new(
        "flclash-32-Shared",
        vec![Arc::clone(&b)],
    ));
    let config = serde_saphyr::from_str(&format!("{APP}\nurl: http://fixture.test/204")).unwrap();
    let route = parse_proxy_group(
        &config,
        &[
            (a_group.name().into(), Arc::clone(&a_group)),
            (b_group.name().into(), b_group),
            (
                "REJECT".into(),
                Arc::new(WrappedProxy::new(Box::new(meow_proxy::RejectAdapter::new(
                    false,
                )))),
            ),
        ]
        .into_iter()
        .collect(),
        &[],
        &Default::default(),
    )
    .unwrap();
    assert_eq!(a_group.current().as_deref(), Some("flclash-12-Tokyo"));

    let tcp = Metadata::default();
    let udp = Metadata {
        network: Network::Udp,
        ..Default::default()
    };
    let mut old_tcp = route.dial_tcp(&tcp).await.unwrap();
    let old_udp = route.dial_udp(&udp).await.unwrap();
    assert_eq!(tcp_marker(&mut *old_tcp).await, b'A');
    assert_eq!(udp_marker(&*old_udp).await, b'A');

    let snapshot = app_route(route.as_ref()).snapshot(&tcp);
    assert_eq!(snapshot.reason, RouteReason::Selected);
    assert_eq!(
        snapshot.selected_group.as_deref(),
        Some("flclash-12-Shared")
    );
    assert_eq!(snapshot.selected_node.as_deref(), Some("flclash-12-HK"));

    a_probe.store(false, Ordering::Relaxed);
    probe(app_route(route.as_ref()), 3).await;
    let mut new_tcp = route.dial_tcp(&tcp).await.unwrap();
    let new_udp = route.dial_udp(&udp).await.unwrap();
    assert_eq!(tcp_marker(&mut *new_tcp).await, b'B');
    assert_eq!(udp_marker(&*new_udp).await, b'B');
    assert_eq!(tcp_marker(&mut *old_tcp).await, b'A');
    assert_eq!(udp_marker(&*old_udp).await, b'A');
    assert_eq!(
        app_route(route.as_ref())
            .snapshot(&udp)
            .selected_group
            .as_deref(),
        Some("flclash-32-Shared"),
    );

    a_probe.store(true, Ordering::Relaxed);
    probe(app_route(route.as_ref()), 1).await;
    assert_eq!(
        route.unwrap_proxy(&tcp, false).unwrap().name(),
        "flclash-32-Tokyo"
    );
    b_probe.store(false, Ordering::Relaxed);
    probe(app_route(route.as_ref()), 3).await;
    assert_eq!(
        route.unwrap_proxy(&tcp, false).unwrap().name(),
        "flclash-12-HK"
    );
    a_probe.store(false, Ordering::Relaxed);
    probe(app_route(route.as_ref()), 3).await;
    assert_eq!(
        app_route(route.as_ref()).snapshot(&tcp).reason,
        RouteReason::Unhealthy
    );
    assert_eq!(route.unwrap_proxy(&udp, false).unwrap().name(), "REJECT");
    assert_eq!(
        route
            .dial_tcp(&tcp)
            .await
            .unwrap()
            .read(&mut [0])
            .await
            .unwrap(),
        0
    );
    assert!(route
        .dial_udp(&udp)
        .await
        .unwrap()
        .read_packet(&mut [0])
        .await
        .is_err());

    a_probe.store(true, Ordering::Relaxed);
    b_probe.store(true, Ordering::Relaxed);
    probe(app_route(route.as_ref()), 1).await;
    assert_eq!(
        route.unwrap_proxy(&tcp, false).unwrap().name(),
        "flclash-32-Tokyo"
    );
}

fn socks_payload(name: &str) -> String {
    format!("proxies: [{{name: {name}, type: socks5, server: 127.0.0.1, port: 1080, udp: true}}]\n")
}

#[tokio::test]
async fn same_name_groups_provider_refresh() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path().join("profile.yaml");
    let a = temp.path().join("source-a.yaml");
    let b = temp.path().join("source-b.yaml");
    std::fs::write(&a, socks_payload("HK One")).unwrap();
    std::fs::write(&b, socks_payload("Tokyo")).unwrap();
    std::fs::write(&profile, format!("
strict: true
dns: {{enable: false}}
proxy-providers:
  flclash-12-pool:
    type: file
    path: ./source-a.yaml
    override: {{additional-prefix: flclash-12-}}
  flclash-32-pool:
    type: file
    path: ./source-b.yaml
    override: {{additional-prefix: flclash-32-}}
proxy-groups:
  - {{name: flclash-12-Nested, type: select, use: [flclash-12-pool], source-name-prefix: flclash-12-}}
  - {{name: flclash-12-Shared, type: select, proxies: [flclash-12-Nested], source-name-prefix: flclash-12-}}
  - {{name: flclash-32-Shared, type: select, use: [flclash-32-pool], source-name-prefix: flclash-32-}}
  - {}
  - name: prefix-is-not-a-keyword
    type: app-route
    interval: 0
    proxies: [flclash-12-Shared]
    node-name-contains: {{flclash-12-Shared: flclash-12-}}
rules: ['MATCH,application']
", APP.trim().replace('\n', "\n    "))).unwrap();
    let config = meow_config::load_config(profile.to_str().unwrap())
        .await
        .unwrap();
    let route = &config.proxies["application"];
    let provider = &config.proxy_providers["flclash-12-pool"];
    let metadata = Metadata::default();
    let current = || route.unwrap_proxy(&metadata, false).unwrap();
    let previous = current();
    assert_eq!(previous.name(), "flclash-12-HK One");
    let wrong = &config.proxies["prefix-is-not-a-keyword"];
    assert_eq!(
        app_route(wrong.as_ref()).snapshot(&metadata).reason,
        RouteReason::NoMatch
    );
    assert_eq!(
        wrong.unwrap_proxy(&metadata, false).unwrap().name(),
        "REJECT"
    );

    std::fs::write(&a, socks_payload("HK Two")).unwrap();
    provider.refresh().await.unwrap();
    assert_eq!(current().name(), "flclash-12-HK Two");
    assert_eq!(previous.name(), "flclash-12-HK One");
    let refreshed = current();
    std::fs::write(&a, "proxies: [").unwrap();
    assert!(provider.refresh().await.is_err());
    assert!(Arc::ptr_eq(&current(), &refreshed));

    std::fs::write(&a, socks_payload("Osaka")).unwrap();
    provider.refresh().await.unwrap();
    assert_eq!(current().name(), "flclash-32-Tokyo");
}

#[tokio::test]
async fn filtered_round_robin_advances_only_on_dial() {
    let balance = Arc::new(LoadBalanceGroup::new(
        "balance",
        vec![peer("Tokyo", b'X'), peer("HK A", b'A'), peer("HK B", b'B')],
        LbStrategy::RoundRobin,
    ));
    let nested = Arc::new(SelectorGroup::new("nested", vec![balance]));
    let builtins = meow_config::rebuild_from_raw(&Default::default()).unwrap();
    let route = AppRouteGroup::new(
        "app",
        vec![AppRouteCandidate::new(nested, "hk")],
        Arc::clone(&builtins.proxies["REJECT"]),
        "http://probe.test/204".into(),
        "204".into(),
        Default::default(),
    );
    let metadata = Metadata::default();
    for (name, marker) in [("HK A", b'A'), ("HK B", b'B'), ("HK A", b'A')] {
        for _ in 0..2 {
            assert_eq!(
                route.snapshot(&metadata).selected_node.as_deref(),
                Some(name)
            );
        }
        let mut flow = route.dial_tcp(&metadata).await.unwrap();
        assert_eq!(tcp_marker(&mut *flow).await, marker);
    }
}

#[tokio::test(start_paused = true)]
async fn manual_selection_and_udp_policy() {
    let (selected, selected_probe) = peer_with_probe("Selected", b'S');
    let mut proxies = meow_config::rebuild_from_raw(&Default::default())
        .unwrap()
        .proxies;
    proxies.insert("Selected".into(), selected);
    proxies.insert("Alternate".into(), peer("Alternate", b'A'));
    let manual = parse_proxy_group(
        &serde_saphyr::from_str(
            "{name: Manual, type: select, proxies: [Selected, Alternate], disable-udp: true}",
        )
        .unwrap(),
        &proxies,
        &[],
        &Default::default(),
    )
    .unwrap();
    proxies.insert("Manual".into(), Arc::clone(&manual));
    let application = parse_proxy_group(
        &serde_saphyr::from_str("{name: Application, type: app-route, proxies: [Manual], empty-fallback: REJECT, url: 'http://fixture.test/204'}").unwrap(),
        &proxies, &[], &Default::default(),
    ).unwrap();
    let route = app_route(application.as_ref());
    let choice = |network| {
        route.snapshot(&Metadata {
            network,
            ..Default::default()
        })
    };

    assert_eq!(
        choice(Network::Tcp).selected_node.as_deref(),
        Some("Selected")
    );
    assert_eq!(choice(Network::Udp).reason, RouteReason::Unhealthy);
    selected_probe.store(false, Ordering::Relaxed);
    probe(route, 3).await;
    assert_eq!(choice(Network::Tcp).reason, RouteReason::Unhealthy);
    assert_eq!(manual.current().as_deref(), Some("Selected"));

    manual.selection().unwrap().set("Alternate").await.unwrap();
    assert_eq!(
        choice(Network::Tcp).selected_node.as_deref(),
        Some("Alternate")
    );
    assert_eq!(manual.current().as_deref(), Some("Alternate"));
}

#[tokio::test]
async fn malformed_app_route_cannot_fall_through_to_direct() {
    let error = meow_config::load_config_from_str(
        "
dns: {enable: false}
proxy-groups:
  - {name: Application, type: app-route, proxies: [REJECT], empty-fallback: DIRECT}
rules: ['MATCH,Application', 'MATCH,DIRECT']
",
    )
    .await
    .err()
    .unwrap();
    assert!(error
        .to_string()
        .contains("app-route empty-fallback must be REJECT"));
}

#[tokio::test]
async fn app_route_rejects_foreign_references_through_the_reachable_graph() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path().join("profile.yaml");
    std::fs::write(temp.path().join("empty.yaml"), "proxies: []").unwrap();
    for (case, nested, dialer) in [
        (
            "unselected static node",
            "type: select, proxies: [DIRECT, flclash-32-node]",
            "",
        ),
        (
            "group with forged prefix",
            "type: select, proxies: [flclash-32-Other]",
            "",
        ),
        (
            "empty provider with forged prefix",
            "type: select, use: [flclash-32-pool]",
            "",
        ),
        (
            "relay hop",
            "type: relay, proxies: [flclash-12-node, flclash-32-node]",
            "",
        ),
        (
            "dialer",
            "type: select, proxies: [flclash-12-node]",
            ", dialer-proxy: flclash-32-Other",
        ),
    ] {
        let yaml = format!("
strict: false
dns: {{enable: false}}
proxies:
  - {{name: flclash-12-node, type: socks5, server: 127.0.0.1, port: 1080{dialer}}}
  - {{name: flclash-32-node, type: socks5, server: 127.0.0.1, port: 1081}}
proxy-providers:
  flclash-32-pool:
    type: file
    path: ./empty.yaml
    override: {{additional-prefix: flclash-12-}}
proxy-groups:
  - {{name: flclash-32-Other, type: select, proxies: [flclash-32-node], source-name-prefix: flclash-12-}}
  - {{name: flclash-12-Nested, {nested}, source-name-prefix: flclash-12-}}
  - {{name: flclash-12-Shared, type: select, proxies: [flclash-12-Nested], source-name-prefix: flclash-12-}}
  - {{name: Application, type: app-route, proxies: [flclash-12-Shared], interval: 0}}
rules: ['MATCH,Application']
");
        std::fs::write(&profile, yaml).unwrap();
        let error = meow_config::load_config(profile.to_str().unwrap())
            .await
            .err();
        assert!(
            error.is_some_and(|e| e.to_string().contains("app-route")),
            "config accepted a foreign {case}"
        );
    }

    let config = meow_config::load_config_from_str("
strict: true
dns: {enable: false}
proxies:
  - {name: flclash-12-node, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: flclash-12-Front}
proxy-groups:
  - {name: flclash-12-Front, type: select, proxies: [DIRECT]}
  - {name: flclash-12-Nested, type: select, proxies: [flclash-12-node, DIRECT]}
  - {name: flclash-12-Shared, type: select, proxies: [flclash-12-Nested]}
  - {name: Application, type: app-route, proxies: [flclash-12-Shared], interval: 0}
rules: ['MATCH,Application']
").await.unwrap();
    let app = app_route(config.proxies["Application"].as_ref());
    assert_eq!(
        app.snapshot(&Metadata::default()).selected_node.as_deref(),
        Some("flclash-12-node")
    );
    config.proxies["flclash-12-Nested"]
        .selection()
        .unwrap()
        .set("DIRECT")
        .await
        .unwrap();
    assert_eq!(
        app.snapshot(&Metadata::default()).selected_node.as_deref(),
        Some("DIRECT")
    );
}

#[tokio::test]
async fn app_route_rejects_a_foreign_dialer_added_by_provider_refresh() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path().join("profile.yaml");
    let nodes = temp.path().join("nodes.yaml");
    std::fs::write(
        &profile,
        "
strict: true
dns: {enable: false}
proxy-providers:
  flclash-12-pool:
    type: file
    path: ./nodes.yaml
    override: {additional-prefix: flclash-12-}
proxies:
  - {name: flclash-32-foreign, type: socks5, server: 127.0.0.1, port: 1081}
proxy-groups:
  - {name: flclash-32-Other, type: select, proxies: [flclash-32-foreign]}
  - {name: flclash-12-Nested, type: select, use: [flclash-12-pool]}
  - {name: flclash-12-Shared, type: select, proxies: [flclash-12-Nested]}
  - {name: Application, type: app-route, proxies: [flclash-12-Shared], interval: 0}
rules: ['MATCH,Application']
",
    )
    .unwrap();
    let node = "{name: HK, type: socks5, server: 127.0.0.1, port: 1080";
    std::fs::write(&nodes, format!("proxies: [{node}}}]")).unwrap();
    let config = meow_config::load_config(profile.to_str().unwrap())
        .await
        .unwrap();
    let route = app_route(config.proxies["Application"].as_ref());
    let provider = &config.proxy_providers["flclash-12-pool"];
    let selected = || route.snapshot(&Metadata::default()).selected_node;
    assert_eq!(selected().as_deref(), Some("flclash-12-HK"));

    std::fs::write(
        &nodes,
        format!("proxies: [{node}, dialer-proxy: flclash-32-Other}}]"),
    )
    .unwrap();
    provider.refresh().await.unwrap();
    assert_eq!(
        selected(),
        None,
        "refreshed node must not use a foreign dialer"
    );

    std::fs::write(&nodes, format!("proxies: [{node}, dialer-proxy: DIRECT}}]")).unwrap();
    provider.refresh().await.unwrap();
    assert_eq!(selected().as_deref(), Some("flclash-12-HK"));
}

#[tokio::test]
async fn app_route_source_id_cannot_relabel_a_qualified_candidate() {
    let error = meow_config::load_config_from_str(
        "
dns: {enable: false}
proxy-groups:
  - {name: flclash-12-source, type: select, proxies: [DIRECT]}
  - name: Application
    type: app-route
    proxies: [flclash-12-source]
    app-route-source-ids: {flclash-12-source: 32}
rules: ['MATCH,Application']
",
    )
    .await
    .err()
    .unwrap();
    assert!(error
        .to_string()
        .contains("source 32 disagrees with namespace 12"));
}

#[tokio::test]
async fn app_route_explicit_literal_scope_keeps_qualified_looking_group_and_provider_names() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path().join("profile.yaml");
    std::fs::write(
        temp.path().join("nodes.yaml"),
        "proxies: [{name: flclash-90-HK, type: socks5, server: 127.0.0.1, port: 1080}]",
    )
    .unwrap();
    std::fs::write(
        &profile,
        r#"
strict: true
dns: {enable: false}
proxy-providers:
  flclash-80-pool:
    type: file
    path: ./nodes.yaml
proxy-groups:
  - {name: flclash-70-Auto, type: select, use: [flclash-80-pool], source-name-prefix: ''}
  - name: Application
    type: app-route
    proxies: [flclash-70-Auto]
    app-route-source-ids: {flclash-70-Auto: '0001'}
    node-name-contains: {flclash-70-Auto: flclash-90}
rules: ['MATCH,Application']
"#,
    )
    .unwrap();
    let config = meow_config::load_config(profile.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(
        app_route(config.proxies["Application"].as_ref())
            .snapshot(&Metadata::default())
            .selected_node
            .as_deref(),
        Some("flclash-90-HK")
    );
}

#[tokio::test]
async fn app_route_explicit_literal_scope_rejects_a_group_with_another_owner() {
    let error = meow_config::load_config_from_str(
        r#"
strict: true
dns: {enable: false}
proxy-groups:
  - {name: flclash-80-Other, type: select, proxies: [DIRECT], source-name-prefix: flclash-80-}
  - {name: flclash-70-Auto, type: select, proxies: [flclash-80-Other], source-name-prefix: ''}
  - name: Application
    type: app-route
    proxies: [flclash-70-Auto]
    app-route-source-ids: {flclash-70-Auto: '0001'}
rules: ['MATCH,Application']
"#,
    )
    .await
    .err()
    .unwrap();
    assert!(error.to_string().contains("flclash-80-Other"), "{error:#}");
}

#[tokio::test]
async fn app_route_literal_scope_cannot_hide_a_foreign_outbound_in_a_fused_config() {
    let error = meow_config::load_config_from_str(
        r#"
strict: true
dns: {enable: false}
proxies:
  - {name: flclash-80-HK, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: flclash-80-Other, type: select, proxies: [flclash-80-HK], source-name-prefix: flclash-80-}
  - {name: Auto, type: select, proxies: [flclash-80-HK], source-name-prefix: ''}
  - {name: Application, type: app-route, proxies: [Auto], app-route-source-ids: {Auto: '42'}}
rules: ['MATCH,Application']
"#,
    )
    .await
    .err()
    .expect("a literal source must not make another profile's outbound eligible");
    assert!(error.to_string().contains("flclash-80-Other"), "{error:#}");
}

#[tokio::test]
async fn app_route_chained_transport_reuses_only_the_same_pinned_path() {
    let config = meow_config::load_config_from_str(
        "
dns: {enable: false}
strict: true
proxies:
  - {name: Exit, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: Front}
proxy-groups:
  - {name: Front, type: select, proxies: [DIRECT]}
  - {name: Source, type: select, proxies: [Exit]}
  - {name: Application, type: app-route, proxies: [Source]}
rules: ['MATCH,Application']
",
    )
    .await
    .unwrap();
    let exit = &config.proxies["Exit"];
    let first = peer("front-a", b'A');
    let second = peer("front-b", b'B');
    let adapter = exit
        .app_route_transport(Arc::clone(&first), &[1, 0, 1], false)
        .unwrap()
        .unwrap();
    let reused = exit
        .app_route_transport(Arc::clone(&first), &[1, 0, 1], false)
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&adapter, &reused));
    let different_front = exit
        .app_route_transport(second, &[1, 0, 2], false)
        .unwrap()
        .unwrap();
    let probe = exit
        .app_route_transport(first, &[1, 1, 1], true)
        .unwrap()
        .unwrap();
    assert!(!Arc::ptr_eq(&adapter, &different_front));
    assert!(!Arc::ptr_eq(&adapter, &probe));
    assert!(!Arc::ptr_eq(
        &adapter,
        &(Arc::clone(exit) as Arc<dyn ProxyAdapter>)
    ));
}

#[tokio::test]
async fn app_route_relay_keyword_and_udp_use_the_exit_for_the_same_destination() {
    let builtins = meow_config::rebuild_from_raw(&Default::default()).unwrap();
    let front: Arc<dyn Proxy> = Arc::new(LoadBalanceGroup::new(
        "front-group",
        vec![Arc::clone(&builtins.proxies["DIRECT"]), peer("Front", b'F')],
        LbStrategy::ConsistentHashing,
    ));
    let relay = Arc::new(RelayGroup::new(
        "relay-label",
        vec![Arc::clone(&front), peer("Actual Exit", b'E')],
    ));
    let route = AppRouteGroup::new(
        "application",
        vec![AppRouteCandidate::new(relay, "actual exit")],
        Arc::clone(&builtins.proxies["REJECT"]),
        "http://127.0.0.1/204".into(),
        "204".into(),
        Default::default(),
    );
    let destination = |front_name| {
        (1..=200)
            .map(|n| Metadata {
                network: Network::Udp,
                host: format!("host-{n}.test").into(),
                dst_port: 53,
                ..Default::default()
            })
            .find(|meta| front.unwrap_proxy(meta, false).unwrap().name() == front_name)
            .unwrap()
    };
    let udp = destination("DIRECT");
    assert_eq!(
        route.snapshot(&udp).selected_node.as_deref(),
        Some("Actual Exit")
    );
    assert_eq!(
        udp_marker(route.dial_udp(&udp).await.unwrap().as_ref()).await,
        b'E'
    );

    let mut tcp = destination("Front");
    assert_eq!(route.snapshot(&tcp).reason, RouteReason::Unhealthy);
    tcp.network = Network::Tcp;
    assert_eq!(
        route.snapshot(&tcp).selected_node.as_deref(),
        Some("Actual Exit")
    );
    assert_eq!(
        tcp_marker(route.dial_tcp(&tcp).await.unwrap().as_mut()).await,
        b'E'
    );
}

#[tokio::test]
async fn app_route_relay_dials_the_matching_fallback_before_a_transparent_tail() {
    let builtins = meow_config::rebuild_from_raw(&Default::default()).unwrap();
    let front: Arc<dyn Proxy> = Arc::new(LoadBalanceGroup::new(
        "front",
        vec![Arc::clone(&builtins.proxies["DIRECT"]), peer("Front", b'F')],
        LbStrategy::ConsistentHashing,
    ));
    let exit = Arc::new(FallbackGroup::new(
        "exit",
        vec![peer("Tokyo", b'T'), peer("HK", b'H')],
    ));
    let relay = Arc::new(RelayGroup::new(
        "Relay",
        vec![
            Arc::clone(&front),
            exit,
            Arc::clone(&builtins.proxies["COMPATIBLE"]),
        ],
    ));
    let route = AppRouteGroup::new(
        "application",
        vec![AppRouteCandidate::new(relay, "HK")],
        Arc::clone(&builtins.proxies["REJECT"]),
        "http://127.0.0.1/204".into(),
        "204".into(),
        Default::default(),
    );
    let destination = |front_name, network| {
        (1..=200)
            .map(|n| Metadata {
                network,
                host: format!("host-{n}.test").into(),
                dst_port: 53,
                ..Default::default()
            })
            .find(|meta| front.unwrap_proxy(meta, false).unwrap().name() == front_name)
            .unwrap()
    };
    let tcp = destination("Front", Network::Tcp);
    let udp = destination("DIRECT", Network::Udp);
    for meta in [&tcp, &udp] {
        assert_eq!(route.snapshot(meta).selected_node.as_deref(), Some("HK"));
    }
    assert_eq!(
        tcp_marker(route.dial_tcp(&tcp).await.unwrap().as_mut()).await,
        b'H'
    );
    assert_eq!(
        udp_marker(route.dial_udp(&udp).await.unwrap().as_ref()).await,
        b'H'
    );
}
