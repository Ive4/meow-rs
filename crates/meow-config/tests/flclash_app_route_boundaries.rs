use meow_common::{Metadata, Network, Proxy};
use meow_proxy::{AppRouteGroup, RouteReason};
use std::time::Duration;
use tokio::net::TcpListener;

fn route(proxy: &dyn Proxy) -> &AppRouteGroup {
    proxy.as_any().unwrap().downcast_ref().unwrap()
}

#[tokio::test]
async fn rewrite_decimal_ids_keep_namespace_identity() {
    let mut errors = Vec::new();
    for id in ["0001", "9223372036854775808"] {
        let yaml = format!(
            r#"
strict: true
dns: {{enable: false}}
proxy-groups:
  - name: flclash-{id}-Auto
    type: select
    source-name-prefix: flclash-{id}-
    proxies: [DIRECT]
  - {{name: Application, type: app-route, proxies: [flclash-{id}-Auto]}}
rules: ['MATCH,Application']
"#
        );
        let built = meow_config::load_config_from_str(&yaml).await;
        if let Err(error) = built {
            errors.push(format!("{id}: {error:#}"));
        }
    }
    assert!(errors.is_empty(), "{errors:?}");
}

#[tokio::test]
async fn rewrite_source_id_map_accepts_the_lossless_string() {
    let built = meow_config::load_config_from_str(
        r#"
strict: true
dns: {enable: false}
proxy-groups:
  - {name: Auto, type: select, proxies: [DIRECT]}
  - name: Application
    type: app-route
    proxies: [Auto]
    app-route-source-ids: {Auto: '9223372036854775808'}
rules: ['MATCH,Application']
"#,
    )
    .await;
    assert!(built.is_ok(), "{:#}", built.err().unwrap());
}

#[tokio::test]
async fn unqualified_single_source_keeps_literal_node_name() {
    let built = meow_config::load_config_from_str(
        r#"
strict: true
dns: {enable: false}
proxies:
  - {name: flclash-70-HK, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: Auto, type: select, proxies: [flclash-70-HK]}
  - name: Application
    type: app-route
    proxies: [Auto]
    app-route-source-ids: {Auto: 42}
    node-name-contains: {Auto: HK}
rules: ['MATCH,Application']
"#,
    )
    .await;
    assert!(built.is_ok(), "{:#}", built.err().unwrap());
}

#[tokio::test]
async fn relay_applies_keyword_to_nested_exit_members() {
    let built = meow_config::load_config_from_str(
        r#"
strict: true
dns: {enable: false}
proxies:
  - {name: Tokyo, type: socks5, server: 127.0.0.1, port: 1080, udp: true}
  - {name: HK, type: socks5, server: 127.0.0.1, port: 1081, udp: true}
proxy-groups:
  - {name: Exit, type: fallback, proxies: [Tokyo, HK]}
  - {name: Relay, type: relay, proxies: [DIRECT, Exit]}
  - {name: Application, type: app-route, proxies: [Relay], node-name-contains: {Relay: HK}}
rules: ['MATCH,Application']
"#,
    )
    .await
    .unwrap();
    let app = route(built.proxies["Application"].as_ref());
    let snapshots = [Network::Tcp, Network::Udp].map(|network| {
        app.snapshot(&Metadata {
            network,
            ..Metadata::default()
        })
    });
    assert!(
        snapshots
            .iter()
            .all(|s| s.selected_node.as_deref() == Some("HK")),
        "TCP and UDP: {snapshots:?}"
    );
}

#[tokio::test]
async fn a_matching_leaf_with_rejecting_dialer_is_unhealthy() {
    let built = meow_config::load_config_from_str(
        r#"
strict: true
dns: {enable: false}
proxies:
  - {name: HK, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: Front}
proxy-groups:
  - {name: Front, type: select, proxies: [REJECT]}
  - {name: Auto, type: select, proxies: [HK]}
  - {name: Application, type: app-route, proxies: [Auto], node-name-contains: {Auto: HK}}
rules: ['MATCH,Application']
"#,
    )
    .await
    .unwrap();
    let app = route(built.proxies["Application"].as_ref());
    assert_eq!(
        app.snapshot(&Metadata::default()).reason,
        RouteReason::Unhealthy
    );
}

fn probe_timeout_profile(port: u16, timeout_ms: u64, route_timeout: Option<u64>) -> String {
    let route_timeout = route_timeout.map_or_else(String::new, |ms| format!(", timeout: {ms}"));
    format!(
        r#"
strict: true
delay-test-timeout: {timeout_ms}
dns: {{enable: false}}
proxies:
  - {{name: HK, type: socks5, server: 127.0.0.1, port: {port}}}
proxy-groups:
  - {{name: Auto, type: select, proxies: [HK]}}
  - {{name: Application, type: app-route, proxies: [Auto], url: 'http://127.0.0.1:9/'{route_timeout}}}
rules: ['MATCH,Application']
"#
    )
}

#[tokio::test]
async fn changing_effective_default_timeout_invalidates_prior_observation() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let yaml = |timeout_ms| probe_timeout_profile(port, timeout_ms, None);
    let before = meow_config::load_config_from_str(&yaml(35)).await.unwrap();
    let after = meow_config::load_config_from_str(&yaml(1000))
        .await
        .unwrap();
    let prior = route(before.proxies["Application"].as_ref());
    let next = route(after.proxies["Application"].as_ref());
    let timeout = before.raw.default_delay_timeout();
    assert_eq!(timeout, 35);
    assert_eq!(after.raw.default_delay_timeout(), 1000);
    for _ in 0..3 {
        assert_eq!(prior.probe(Duration::from_millis(timeout)).await, (0, 1));
    }
    assert_eq!(
        prior.snapshot(&Metadata::default()).reason,
        RouteReason::Unhealthy
    );
    assert_eq!(
        next.snapshot(&Metadata::default()).reason,
        RouteReason::Selected
    );
    next.install_handoff(prior, next.prepare_handoff(prior));
    assert_eq!(
        next.snapshot(&Metadata::default()).reason,
        RouteReason::Selected
    );
}

#[tokio::test]
async fn replacing_route_timeout_carries_health_only_if_the_effective_timeout_matches() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let before = meow_config::load_config_from_str(&probe_timeout_profile(port, 1000, Some(35)))
        .await
        .unwrap();
    let prior = route(before.proxies["Application"].as_ref());
    for _ in 0..3 {
        assert_eq!(prior.probe(Duration::from_millis(35)).await, (0, 1));
    }
    assert_eq!(
        prior.snapshot(&Metadata::default()).reason,
        RouteReason::Unhealthy
    );

    for (default_ms, expected) in [(1000, RouteReason::Selected), (35, RouteReason::Unhealthy)] {
        let rebuilt =
            meow_config::load_config_from_str(&probe_timeout_profile(port, default_ms, None))
                .await
                .unwrap();
        let next = route(rebuilt.proxies["Application"].as_ref());
        next.install_handoff(prior, next.prepare_handoff(prior));
        assert_eq!(next.snapshot(&Metadata::default()).reason, expected);
    }
}

#[tokio::test]
async fn same_source_provider_body_keeps_its_named_dialer() {
    let tmp = tempfile::tempdir().unwrap();
    let nodes = tmp.path().join("nodes.yaml");
    let profile = tmp.path().join("profile.yaml");
    std::fs::write(
        &nodes,
        r#"
proxies:
  - {name: HK, type: socks5, server: 127.0.0.1, port: 1081, dialer-proxy: front}
"#,
    )
    .unwrap();
    std::fs::write(
        &profile,
        r#"
strict: true
dns: {enable: false}
proxies:
  - {name: flclash-12-front, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: front, type: socks5, server: 127.0.0.1, port: 1082}
  - {name: flclash-13-front, type: socks5, server: 127.0.0.1, port: 1083}
proxy-providers:
  flclash-12-feed:
    type: file
    path: ./nodes.yaml
    override: {additional-prefix: flclash-12-}
proxy-groups:
  - {name: flclash-12-Auto, type: select, use: [flclash-12-feed], source-name-prefix: flclash-12-}
  - {name: Application, type: app-route, proxies: [flclash-12-Auto]}
rules: ['MATCH,Application']
"#,
    )
    .unwrap();
    let built = meow_config::load_config(profile.to_str().unwrap())
        .await
        .unwrap();
    let app = route(built.proxies["Application"].as_ref());
    let meta = Metadata::default();
    let plan = meow_common::ProxyAdapter::prepare_connection(app, &meta).unwrap();
    let chain = plan.prepared_chain().unwrap();
    assert_eq!(chain[0].as_ref(), "flclash-12-HK");
    assert_eq!(chain[1].as_ref(), "flclash-12-front");

    std::fs::write(
        nodes,
        "proxies: [{name: HK, type: socks5, server: 127.0.0.1, port: 1081, dialer-proxy: flclash-13-front}]",
    )
    .unwrap();
    built.proxy_providers["flclash-12-feed"]
        .refresh()
        .await
        .unwrap();
    assert_eq!(app.snapshot(&meta).reason, RouteReason::Unhealthy);
}

#[tokio::test]
async fn relay_probes_can_fail_over_to_an_alternate_matching_exit() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let alternate = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alternate_port = alternate.local_addr().unwrap().port();
    let alternate_peer = tokio::spawn(async move {
        for _ in 0..3 {
            let (stream, _) = alternate.accept().await.unwrap();
            drop(stream);
        }
    });
    let yaml = format!(
        r#"
strict: true
dns: {{enable: false}}
proxies:
  - {{name: HK-A, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}
  - {{name: HK-B, type: socks5, server: 127.0.0.1, port: {alternate_port}, udp: true}}
proxy-groups:
  - {{name: Exit, type: fallback, proxies: [HK-A, HK-B]}}
  - {{name: Relay, type: relay, proxies: [DIRECT, Exit]}}
  - {{name: Application, type: app-route, proxies: [Relay], node-name-contains: {{Relay: HK}}, url: 'http://127.0.0.1:9/'}}
rules: ['MATCH,Application']
"#
    );
    let config = meow_config::load_config_from_str(&yaml).await.unwrap();
    let app = route(config.proxies["Application"].as_ref());
    assert_eq!(
        app.snapshot(&Metadata::default()).selected_node.as_deref(),
        Some("HK-A")
    );
    for _ in 0..3 {
        assert_eq!(app.probe(Duration::from_millis(250)).await, (0, 2));
    }
    tokio::time::timeout(Duration::from_secs(1), alternate_peer)
        .await
        .unwrap()
        .unwrap();
    let result = app.snapshot(&Metadata::default());
    assert_eq!(result.selected_node.as_deref(), Some("HK-B"), "{result:?}");
}

#[tokio::test]
async fn rejected_user_flow_keeps_lazy_app_probe_eligible_to_recover() {
    let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = stalled.local_addr().unwrap().port();
    let yaml = format!(
        r#"
strict: true
dns: {{enable: false}}
proxies:
  - {{name: HK, type: socks5, server: 127.0.0.1, port: {port}}}
proxy-groups:
  - {{name: Auto, type: select, proxies: [HK]}}
  - {{name: Application, type: app-route, proxies: [Auto], lazy: true, url: 'http://127.0.0.1:9/'}}
rules: ['MATCH,Application']
"#
    );
    let config = meow_config::load_config_from_str(&yaml).await.unwrap();
    let app = route(config.proxies["Application"].as_ref());
    let user = Metadata {
        conn_type: meow_common::ConnType::Tun,
        host: "unit.test".into(),
        dst_port: 443,
        ..Metadata::default()
    };
    for _ in 0..3 {
        assert_eq!(app.probe(Duration::from_millis(35)).await, (0, 1));
    }
    assert_eq!(app.snapshot(&user).reason, RouteReason::Unhealthy);
    let before = app.usage_generation();
    let prepared = meow_common::ProxyAdapter::prepare_connection(app, &user).unwrap();
    assert_eq!(prepared.prepared_chain().unwrap()[0].as_ref(), "REJECT");
    let _flow = prepared.dial_tcp(&user).await.unwrap();
    assert!(
        app.usage_generation() > before,
        "a lazy route has no signal to probe again"
    );
}
