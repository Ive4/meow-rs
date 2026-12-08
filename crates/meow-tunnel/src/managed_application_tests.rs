use crate::managed_application::{CapturedFlow, ManagedApplicationIngress};
use crate::{ProcessLookupMode, Tunnel};
use meow_common::DnsMode;
use meow_dns::{HostEntry, Resolver};
use meow_trie::DomainTrie;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{timeout, Instant};
use uuid::Uuid;

const IMAGE: &str = "/fixture/应用, Suite/owner";

fn fixture(resolver: Resolver) -> Tunnel {
    let tunnel = Tunnel::new(Arc::new(resolver));
    let raw = meow_config::parse_raw_yaml(
        r#"
find-process-mode: off
local-application-rules:
  - 'AND,((IN-TYPE,MANAGED-APPLICATION),(PROCESS-PATH-REGEX,(?-i:\A/fixture/应用\x{2c} Suite/owner\z))),DIRECT'
rules:
  - 'PROCESS-PATH-REGEX,owner,REJECT'
  - MATCH,REJECT
"#,
    )
    .unwrap();
    let rebuilt = meow_config::rebuild_from_raw_with_resolver(
        &raw,
        Some(&tunnel.resolver_slot()),
        None,
        &Default::default(),
        None,
        &meow_proxy::SelectionBacking::unpersisted(),
    )
    .unwrap();
    assert_eq!(rebuilt.local_application_rules.len(), 1);
    tunnel.update_routing_with_local_applications(
        rebuilt.proxies,
        rebuilt.rules,
        rebuilt.sub_rules,
        rebuilt.dialer_registry,
        rebuilt.local_application_rules,
    );
    tunnel.set_process_lookup_mode(ProcessLookupMode::Off);
    tunnel
}

fn flow(generation: Uuid, destination: SocketAddr) -> CapturedFlow {
    CapturedFlow {
        generation,
        source: "127.0.0.2:45678".parse().unwrap(),
        destination,
        image_path: Some(IMAGE.into()),
    }
}

#[tokio::test]
async fn managed_application_ingress_routes_tcp_privately() {
    let tunnel = fixture(Resolver::new(
        vec![],
        vec![],
        DnsMode::Normal,
        DomainTrie::new(),
        true,
        true,
    ));
    let outbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = outbound.local_addr().unwrap();
    let generation = Uuid::new_v4();
    let (mut ingress, adapter) = ManagedApplicationIngress::prepare(
        &tunnel,
        generation,
        Instant::now() + Duration::from_secs(30),
        true,
    );
    ingress.activate().unwrap();

    let (mut client, core) = tokio::io::duplex(128);
    let inbound = flow(generation, destination);
    let conversation = async {
        client.write_u8(7).await.unwrap();
        let (mut peer, _) = outbound.accept().await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 7);
        let current = tunnel.inner().stats.active_connections();
        assert_eq!(current.len(), 1);
        assert!(current[0].metadata.process_path.is_empty());
        assert!(current[0].metadata.process.is_empty());
        assert!(current[0].rule_payload.is_empty());
        peer.write_u8(8).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 8);
        drop(client);
    };
    let (_, result) = timeout(Duration::from_secs(3), async {
        tokio::join!(conversation, adapter.relay_tcp(inbound, core))
    })
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn managed_application_ingress_rejects_stale_session() {
    let outbound = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = outbound.local_addr().unwrap();
    let mut hosts = DomainTrie::new();
    hosts.insert("managed.test", HostEntry::Addresses(vec![destination.ip()]));
    let mut resolver = Resolver::new(vec![], vec![], DnsMode::FakeIp, hosts, true, true);
    let pool = Arc::new(
        meow_dns::fakeip::Pool::new(
            "198.18.0.1/16".parse().unwrap(),
            Arc::new(meow_dns::fakeip::MemoryStore::new(32)),
        )
        .unwrap(),
    );
    let fake = pool.lookup("managed.test");
    resolver.set_fakeip_v4(pool);
    let tunnel = fixture(resolver);
    let generation = Uuid::new_v4();
    let expiry = Instant::now() + Duration::from_secs(30);
    let (mut first, old_adapter) =
        ManagedApplicationIngress::prepare(&tunnel, generation, expiry, true);
    let new_generation = Uuid::new_v4();
    let (mut second, new_adapter) =
        ManagedApplicationIngress::prepare(&tunnel, new_generation, expiry, true);
    let fake_destination = SocketAddr::new(fake, destination.port());

    first.activate().unwrap();
    let (mut conflicting, conflicting_adapter) =
        ManagedApplicationIngress::prepare(&tunnel, Uuid::new_v4(), expiry, true);
    assert_eq!(
        conflicting.activate().unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert!(old_adapter.is_live());
    first.revoke();
    assert_eq!(
        first.activate().unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    second.activate().unwrap();
    assert!(!conflicting_adapter.is_live());
    assert_eq!(
        conflicting.activate().unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );

    let (_, core) = tokio::io::duplex(128);
    let error = old_adapter
        .relay_tcp(flow(new_generation, fake_destination), core)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    let (_, core) = tokio::io::duplex(128);
    let error = new_adapter
        .relay_tcp(flow(generation, fake_destination), core)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);

    let mut invalid = flow(new_generation, fake_destination);
    invalid.image_path = Some("owner".into());
    let (_, core) = tokio::io::duplex(128);
    assert_eq!(
        new_adapter
            .relay_tcp(invalid, core)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );

    let mut invalid = flow(new_generation, fake_destination);
    invalid.source.set_port(0);
    let (_, core) = tokio::io::duplex(128);
    assert_eq!(
        new_adapter
            .relay_udp(invalid, core)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );

    let mut unknown = flow(new_generation, fake_destination);
    unknown.image_path = None;
    let (_, core) = tokio::io::duplex(128);
    assert_eq!(
        new_adapter
            .relay_tcp(unknown, core)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );

    let (mut adapter_io, core) = tokio::io::duplex(128);
    let conversation = async {
        adapter_io.write_u16(1).await.unwrap();
        adapter_io.write_u8(9).await.unwrap();
        let mut buffer = [0; 1];
        let (len, peer) = outbound.recv_from(&mut buffer).await.unwrap();
        assert_eq!(len, 1);
        assert_eq!(buffer[0], 9);
        outbound.send_to(&[10], peer).await.unwrap();
        assert_eq!(adapter_io.read_u16().await.unwrap(), 1);
        assert_eq!(adapter_io.read_u8().await.unwrap(), 10);
        let rows = tunnel.inner().stats.active_connections();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].metadata.host, "managed.test");
        assert_eq!(rows[0].metadata.src_port, 45678);
        assert!(rows[0].metadata.process_path.is_empty());
        drop(second);
        assert_eq!(adapter_io.read(&mut buffer).await.unwrap(), 0);
    };
    let (_, result) = timeout(Duration::from_secs(3), async {
        tokio::join!(
            conversation,
            new_adapter.relay_udp(flow(new_generation, fake_destination), core)
        )
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
    assert!(tunnel.inner().stats.active_connections().is_empty());
}

#[tokio::test(start_paused = true)]
async fn managed_application_ingress_expires_and_rejects_a_lost_transport() {
    let tunnel = fixture(Resolver::new(
        vec![],
        vec![],
        DnsMode::Normal,
        DomainTrie::new(),
        true,
        true,
    ));
    let generation = Uuid::new_v4();
    let expiry = Instant::now() + Duration::from_secs(1);
    let (mut owner, adapter) =
        ManagedApplicationIngress::prepare(&tunnel, generation, expiry, false);
    let destination = "127.0.0.1:443".parse().unwrap();
    let (_, stream) = tokio::io::duplex(128);
    assert_eq!(
        adapter
            .relay_udp(flow(generation, destination), stream)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
    owner.activate().unwrap();

    let (_held_client, stream) = tokio::io::duplex(128);
    let result = adapter
        .relay_udp(flow(generation, destination), stream)
        .await;
    assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
    assert!(!adapter.is_live());

    let generation = Uuid::new_v4();
    let (mut replacement, dead_transport) = ManagedApplicationIngress::prepare(
        &tunnel,
        generation,
        Instant::now() + Duration::from_secs(1),
        false,
    );
    drop(dead_transport);
    assert_eq!(
        replacement.activate().unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
}
