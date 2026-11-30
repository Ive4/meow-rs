use async_trait::async_trait;
use meow_common::{
    AdapterType, Metadata, Network, Proxy, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn,
    Result,
};
use meow_config::proxy_parser::{parse_proxy_group, WrappedProxy};
use meow_proxy::{
    AppRouteCandidate, AppRouteGroup, LbStrategy, LoadBalanceGroup, RouteReason, SelectorGroup,
    StreamConn,
};
use std::net::SocketAddr;
use std::sync::Arc;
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
        "127.0.0.1"
    }

    fn support_udp(&self) -> bool {
        true
    }

    async fn dial_tcp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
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

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

fn peer(name: &'static str, marker: u8) -> Arc<dyn Proxy> {
    Arc::new(WrappedProxy::new(Box::new(Peer {
        name,
        marker,
        health: ProxyHealth::new(),
    })))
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

#[tokio::test]
async fn failover_keeps_open_flow() {
    let a = peer("flclash-12-HK", b'A');
    let b = peer("flclash-32-Tokyo", b'B');
    let a_group: Arc<dyn Proxy> = Arc::new(SelectorGroup::new(
        "flclash-12-Shared",
        vec![peer("flclash-12-Tokyo", b'X'), Arc::clone(&a)],
    ));
    let b_group: Arc<dyn Proxy> = Arc::new(SelectorGroup::new(
        "flclash-32-Shared",
        vec![Arc::clone(&b)],
    ));
    let config = serde_saphyr::from_str(APP).unwrap();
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

    a.health().record_delay(0);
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

    a.health().record_delay(10);
    assert_eq!(
        route.unwrap_proxy(&tcp, false).unwrap().name(),
        "flclash-32-Tokyo"
    );
    b.health().record_delay(0);
    assert_eq!(
        route.unwrap_proxy(&tcp, false).unwrap().name(),
        "flclash-12-HK"
    );
    a.health().record_delay(0);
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

    a.health().record_delay(10);
    b.health().record_delay(10);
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

#[tokio::test]
async fn manual_selection_and_udp_policy() {
    let config = meow_config::load_config_from_str(
        "
strict: true
dns: {enable: false}
proxies:
  - {name: Selected, type: socks5, server: 127.0.0.1, port: 1080, udp: true}
  - {name: Alternate, type: socks5, server: 127.0.0.1, port: 1080, udp: true}
proxy-groups:
  - {name: Manual, type: select, proxies: [Selected, Alternate], disable-udp: true}
  - {name: Application, type: app-route, proxies: [Manual], empty-fallback: REJECT}
rules: ['MATCH,Application']
",
    )
    .await
    .unwrap();
    let route = app_route(config.proxies["Application"].as_ref());
    let manual = &config.proxies["Manual"];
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
    config.proxies["Selected"].health().record_delay(0);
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
