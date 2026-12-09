use std::net::IpAddr;

#[tokio::test]
async fn reload_updates_the_resolver_slot_held_by_the_tcp_dns_listener() {
    let home = tempfile::tempdir().unwrap();
    let (logs, _) = tokio::sync::broadcast::channel(16);
    let document = |last: u8| {
        serde_json::json!({
            "ipv6":true,"hosts":{"dns-test.example":[format!("192.0.2.{last}"),format!("2001:db8::{last}")]},
            "tun":{"enable":false},"dns":{"enable":true,"ipv6":true,"use-hosts":true,"use-system-hosts":false,"enhanced-mode":"redir-host","nameserver":["rcode://refused"]},"rules":["MATCH,DIRECT"]
        })
    };
    let engine = flclash::engine::Engine::create(&document(10), home.path(), logs)
        .await
        .unwrap();
    let slot = engine.state.tunnel.resolver_slot();
    for last in [10, 11] {
        if last == 11 {
            engine.reload(&document(last)).await.unwrap();
        }
        assert_eq!(
            slot.read()
                .resolver
                .lookup_hosts_all("dns-test.example")
                .unwrap(),
            [
                IpAddr::from([192, 0, 2, last]),
                format!("2001:db8::{last}").parse::<IpAddr>().unwrap()
            ]
            .as_slice()
        );
    }
    engine.shutdown().await;
}
