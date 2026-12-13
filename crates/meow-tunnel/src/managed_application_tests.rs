use crate::managed_application::{CapturedFlow, ManagedApplicationIngress};
use crate::{ProcessLookupMode, Tunnel};
use meow_common::{
    AdapterType, DelayHistory, DnsMode, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, TunnelMode,
};
use meow_dns::{HostEntry, Resolver};
use meow_trie::DomainTrie;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Notify;
use tokio::time::{timeout, Instant};
use tracing::instrument::WithSubscriber;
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
        assert_eq!(current[0].rule, "AND");
        assert!(current[0].rule_payload.is_empty());
        assert_eq!(
            current[0]
                .chains
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>(),
            vec!["DIRECT"]
        );
        assert!(current[0].metadata.process_path.is_empty());
        assert!(current[0].metadata.process.is_empty());
        peer.write_u8(8).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 8);
        drop(ingress);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    };
    let (_, result) = timeout(Duration::from_secs(3), async {
        tokio::join!(conversation, adapter.relay_tcp(inbound, core))
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
    assert!(tunnel.statistics().active_connections().is_empty());
}

#[cfg(windows)]
#[tokio::test]
async fn managed_application_windows_rejects_an_outbound_without_record_affinity() {
    let tunnel = fixture(Resolver::new(
        vec![],
        vec![],
        DnsMode::Normal,
        DomainTrie::new(),
        true,
        true,
    ));
    tunnel.set_mode(TunnelMode::Global);
    let adapter = Arc::new(HeldPacket(Arc::new(HeldWrite {
        refuse_dial: true,
        ..HeldWrite::default()
    })));
    tunnel.update_proxies(
        [("GLOBAL".into(), adapter as Arc<dyn Proxy>)].into(),
        Default::default(),
    );
    let generation = Uuid::new_v4();
    let (mut ingress, transport) = ManagedApplicationIngress::prepare(
        &tunnel,
        generation,
        Instant::now() + Duration::from_secs(30),
        true,
    );
    ingress.activate().unwrap();
    let remote = "192.0.2.93:443".parse().unwrap();
    let (_io, core) = tokio::io::duplex(128);
    assert_eq!(
        transport
            .relay_tcp(flow(generation, remote), core)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::ConnectionRefused,
    );
    let (_io, core) = tokio::io::duplex(128);
    let result = meow_common::socket_protect::with_windows_redirect_records(
        vec![1, 2, 3],
        transport.relay_tcp(flow(generation, remote), core),
    )
    .await;
    assert_eq!(result.unwrap_err().kind(), ErrorKind::Unsupported);
}

#[tokio::test]
async fn managed_application_ingress_rejects_stale_session() {
    let outbound = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let foreign = UdpSocket::bind("127.0.0.1:0").await.unwrap();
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
    tunnel.set_connection_notes(true);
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

    for captured in [destination, fake_destination] {
        let mapped = captured == fake_destination;
        let (mut adapter_io, core) = tokio::io::duplex(128);
        let conversation = async {
            adapter_io.write_u16(1).await.unwrap();
            adapter_io.write_u8(9).await.unwrap();
            let mut buffer = [0; 1];
            let (len, peer) = outbound.recv_from(&mut buffer).await.unwrap();
            assert_eq!(len, 1);
            assert_eq!(buffer[0], 9);
            foreign.send_to(&[11], peer).await.unwrap();
            assert!(
                timeout(Duration::from_millis(100), adapter_io.read_u16())
                    .await
                    .is_err(),
                "a foreign sender reached the capture stream"
            );
            outbound.send_to(&[10], peer).await.unwrap();
            assert_eq!(adapter_io.read_u16().await.unwrap(), 1);
            assert_eq!(adapter_io.read_u8().await.unwrap(), 10);
            let rows = tunnel.statistics().active_connections();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].metadata.src_port, 45678);
            assert!(rows[0].metadata.process_path.is_empty());
            assert!(rows[0].counters.notes().is_none());
            if mapped {
                assert_eq!(rows[0].metadata.host, "managed.test");
                second.revoke();
                assert_eq!(adapter_io.read(&mut buffer).await.unwrap(), 0);
            }
            drop(adapter_io);
        };
        let (_, result) = timeout(Duration::from_secs(3), async {
            tokio::join!(
                conversation,
                new_adapter.relay_udp(flow(new_generation, captured), core)
            )
        })
        .await
        .unwrap();
        if mapped {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
        } else {
            result.unwrap();
        }
        assert!(tunnel.statistics().active_connections().is_empty());
    }
}

#[tokio::test]
async fn managed_application_ingress_checks_socks_domain_reply_port() {
    timeout(Duration::from_secs(3), async {
        let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut resolver = Resolver::new(
            vec![], vec![], DnsMode::FakeIp, DomainTrie::new(), true, true,
        );
        let pool = Arc::new(meow_dns::fakeip::Pool::new(
            "198.18.0.1/16".parse().unwrap(),
            Arc::new(meow_dns::fakeip::MemoryStore::new(32)),
        ).unwrap());
        let name = "socks-domain.fixture.test";
        let fake = pool.lookup(name);
        resolver.set_fakeip_v4(pool);
        let tunnel = fixture(resolver);
        let raw = meow_config::parse_raw_yaml(&format!(
            "proxies: [{{name: Subscription, type: socks5, server: 127.0.0.1, port: {}, udp: true}}]\nrules: ['MATCH,Subscription']",
            control.local_addr().unwrap().port()
        )).unwrap();
        let routes = meow_config::rebuild_from_raw(&raw).unwrap();
        tunnel.update_routing(routes.proxies, routes.rules, routes.sub_rules, routes.dialer_registry);

        let generation = Uuid::new_v4();
        let (mut owner, transport) = ManagedApplicationIngress::prepare(
            &tunnel, generation, Instant::now() + Duration::from_secs(30), false,
        );
        owner.activate().unwrap();
        let mut captured = flow(generation, SocketAddr::new(fake, 443));
        captured.image_path = None;
        let (mut peer, core) = tokio::io::duplex(128);
        let conversation = async {
            peer.write_all(&[0, 1, 9]).await.unwrap();
            let (mut socks, _) = control.accept().await.unwrap();
            let mut request = [0; 10];
            socks.read_exact(&mut request[..3]).await.unwrap();
            assert_eq!(&request[..3], &[5, 1, 0]);
            socks.write_all(&[5, 0]).await.unwrap();
            socks.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[5, 3, 0, 1]);
            let mut response = vec![5, 0, 0, 1, 127, 0, 0, 1];
            response.extend(relay.local_addr().unwrap().port().to_be_bytes());
            socks.write_all(&response).await.unwrap();

            let mut packet = [0; 128];
            let (len, source) = relay.recv_from(&mut packet).await.unwrap();
            let mut domain_header = vec![0, 0, 0, 3, name.len() as u8];
            domain_header.extend(name.bytes());
            let mut expected = domain_header.clone();
            expected.extend(443u16.to_be_bytes());
            expected.push(9);
            assert_eq!(&packet[..len], expected);

            for foreign_port in [0u16, 444] {
                let mut foreign = domain_header.clone();
                foreign.extend(foreign_port.to_be_bytes());
                foreign.push(11);
                relay.send_to(&foreign, source).await.unwrap();
            }
            assert!(timeout(Duration::from_millis(100), peer.read_u16()).await.is_err());

            let mut valid = domain_header;
            valid.extend(443u16.to_be_bytes());
            valid.push(10);
            relay.send_to(&valid, source).await.unwrap();
            assert_eq!(peer.read_u16().await.unwrap(), 1);
            assert_eq!(peer.read_u8().await.unwrap(), 10);
            drop(peer);
        };
        let (_, routed) = tokio::join!(conversation, transport.relay_udp(captured, core));
        routed.unwrap();
    }).await.unwrap();
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<parking_lot::Mutex<Vec<u8>>>);

impl io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        io::Write::write(&mut *self.0.lock(), bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn managed_application_ingress_keeps_tcp_endpoints_out_of_diagnostics() {
    let mut resolver = Resolver::new(
        vec![],
        vec![],
        DnsMode::FakeIp,
        DomainTrie::new(),
        true,
        true,
    );
    let pool = Arc::new(
        meow_dns::fakeip::Pool::new(
            "198.18.0.1/16".parse().unwrap(),
            Arc::new(meow_dns::fakeip::MemoryStore::new(32)),
        )
        .unwrap(),
    );
    let fake = pool.lookup("private.fixture.test");
    resolver.set_fakeip_v4(pool);
    let tunnel = fixture(resolver);
    tunnel.set_connection_notes(true);
    let generation = Uuid::new_v4();
    let (mut owner, transport) = ManagedApplicationIngress::prepare(
        &tunnel,
        generation,
        Instant::now() + Duration::from_secs(30),
        false,
    );
    owner.activate().unwrap();
    let mut captured = flow(generation, SocketAddr::new(fake, 443));
    // The subscription's immediate REJECT exercises the TCP route and close logs.
    captured.image_path = None;
    let private_source = captured.source.to_string();
    let notes = meow_common::conn_notes::ConnNotes::new();
    let buffer = LogBuffer::default();
    let output = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || output.clone())
        .finish();
    let route_error = async {
        let (client, managed) = tokio::io::duplex(128);
        drop(client);
        meow_common::conn_notes::ConnNotes::scope(
            Some(notes.clone()),
            transport.relay_tcp(captured, managed),
        )
        .await
        .unwrap();

        let (client, managed) = tokio::io::duplex(128);
        drop(client);
        let unmapped = flow(generation, "198.18.240.1:443".parse().unwrap());
        let route_error = transport.relay_tcp(unmapped, managed).await;

        let (client, mut ordinary) = tokio::io::duplex(128);
        drop(client);
        crate::tcp::route_inbound_tcp(
            tunnel.inner(),
            &mut ordinary,
            Metadata {
                src_ip: Some("127.0.0.3".parse().unwrap()),
                src_port: 45679,
                dst_ip: Some("127.0.0.4".parse().unwrap()),
                dst_port: 443,
                ..Default::default()
            },
            &[],
        )
        .await;
        tunnel.set_mode(TunnelMode::Global);
        let refusing = Arc::new(HeldPacket(Arc::new(HeldWrite {
            refuse_dial: true,
            ..HeldWrite::default()
        })));
        tunnel.update_proxies(
            [("GLOBAL".into(), refusing as Arc<dyn Proxy>)].into(),
            Default::default(),
        );
        let private_destination = "192.0.2.93:443".parse().unwrap();
        let (_client, core) = tokio::io::duplex(128);
        let error = transport
            .relay_tcp(flow(generation, private_destination), core)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);

        let (mut client, core) = tokio::io::duplex(128);
        client.write_all(&[0, 1, 9]).await.unwrap();
        let error = transport
            .relay_udp(flow(generation, private_destination), core)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);

        let (mut client, core) = tokio::io::duplex(128);
        client.write_all(&[0, 2, 9]).await.unwrap();
        drop(client);
        let error = transport
            .relay_udp(flow(generation, private_destination), core)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        route_error
    }
    .with_subscriber(subscriber)
    .await;

    assert_eq!(route_error.unwrap_err().kind(), ErrorKind::AddrNotAvailable);
    let logs = String::from_utf8(buffer.0.lock().clone()).unwrap();
    assert!(logs.contains("127.0.0.3:45679"), "{logs}");
    assert!(logs.contains("127.0.0.4:443"), "{logs}");
    assert!(!logs.contains(&private_source), "{logs}");
    assert!(!logs.contains(&fake.to_string()), "{logs}");
    assert!(!logs.contains("private.fixture.test"), "{logs}");
    assert!(!logs.contains("198.18.240.1"), "{logs}");
    assert!(!logs.contains("192.0.2.93"), "{logs}");
    assert!(logs.contains(&generation.to_string()), "{logs}");
    assert!(logs.contains("AddrNotAvailable"), "{logs}");
    assert!(
        logs.contains("TCP dial failed (ConnectionRefused)"),
        "{logs}"
    );
    assert!(
        logs.contains("UDP dial failed (ConnectionRefused)"),
        "{logs}"
    );
    assert!(
        logs.contains("UDP capture stream read failed (UnexpectedEof)"),
        "{logs}"
    );
    assert!(notes.is_empty());
}

#[derive(Default)]
struct HeldWrite {
    accepted: Notify,
    closed: Notify,
    released: Notify,
    health: ProxyHealth,
    refuse_dial: bool,
    no_barrier: bool,
}

struct HeldPacket(Arc<HeldWrite>);

#[async_trait::async_trait]
impl ProxyPacketConn for HeldPacket {
    fn supports_write_quiescence(&self) -> bool {
        !self.0.no_barrier
    }

    async fn read_packet(&self, _buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
        std::future::pending().await
    }

    async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> meow_common::Result<usize> {
        self.0.accepted.notify_one();
        Ok(buf.len())
    }

    fn local_addr(&self) -> meow_common::Result<SocketAddr> {
        Ok("127.0.0.1:1234".parse().unwrap())
    }

    fn close(&self) -> meow_common::Result<()> {
        self.0.closed.notify_one();
        Ok(())
    }

    async fn writes_quiesced(&self) {
        self.0.released.notified().await;
    }
}

#[async_trait::async_trait]
impl ProxyAdapter for HeldPacket {
    fn name(&self) -> &str {
        "GLOBAL"
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Socks5
    }

    fn addr(&self) -> &str {
        "127.0.0.1:1234"
    }

    fn support_udp(&self) -> bool {
        true
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
        assert!(self.0.refuse_dial);
        Err(io::Error::new(
            ErrorKind::ConnectionRefused,
            metadata.remote_address().to_string(),
        )
        .into())
    }

    async fn dial_udp(&self, metadata: &Metadata) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        if self.0.refuse_dial {
            return Err(io::Error::new(
                ErrorKind::ConnectionRefused,
                metadata.remote_address().to_string(),
            )
            .into());
        }
        Ok(Box::new(Self(Arc::clone(&self.0))))
    }

    fn health(&self) -> &ProxyHealth {
        &self.0.health
    }
}

impl Proxy for HeldPacket {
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
}

#[tokio::test]
async fn managed_application_ingress_requires_udp_write_settlement() {
    let tunnel = fixture(Resolver::new(
        vec![],
        vec![],
        DnsMode::Normal,
        DomainTrie::new(),
        true,
        true,
    ));
    let held = Arc::new(HeldWrite {
        no_barrier: true,
        ..HeldWrite::default()
    });
    let proxy = Arc::new(HeldPacket(Arc::clone(&held)));
    tunnel.set_mode(TunnelMode::Global);
    tunnel.update_proxies(
        [("GLOBAL".into(), Arc::clone(&proxy) as Arc<dyn Proxy>)].into(),
        Default::default(),
    );
    let generation = Uuid::new_v4();
    let (mut owner, transport) = ManagedApplicationIngress::prepare(
        &tunnel,
        generation,
        Instant::now() + Duration::from_secs(30),
        false,
    );
    owner.activate().unwrap();
    let dst: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let (mut peer, core) = tokio::io::duplex(128);
    peer.write_all(&[0, 1, 9]).await.unwrap();
    let error = timeout(
        Duration::from_secs(1),
        transport.relay_udp(flow(generation, dst), core),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    let mut accepted = std::pin::pin!(held.accepted.notified());
    assert!(
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(accepted.as_mut().poll(cx).is_pending())
        })
        .await
    );
    timeout(Duration::from_secs(1), held.closed.notified())
        .await
        .unwrap();

    let ordinary = tunnel
        .inner()
        .dial_udp(
            proxy.as_ref(),
            &Metadata {
                network: meow_common::Network::Udp,
                dst_ip: Some(dst.ip()),
                dst_port: dst.port(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ordinary.write_packet(b"ordinary", &dst).await.unwrap(), 8);
}

#[tokio::test]
async fn managed_application_ingress_waits_for_accepted_udp_writes_on_revoke() {
    let tunnel = fixture(Resolver::new(
        vec![],
        vec![],
        DnsMode::Normal,
        DomainTrie::new(),
        true,
        true,
    ));
    tunnel.set_mode(TunnelMode::Global);
    let held = Arc::new(HeldWrite::default());
    tunnel.update_proxies(
        [(
            "GLOBAL".into(),
            Arc::new(HeldPacket(Arc::clone(&held))) as Arc<dyn Proxy>,
        )]
        .into(),
        Default::default(),
    );
    let generation = Uuid::new_v4();
    let (mut owner, transport) = ManagedApplicationIngress::prepare(
        &tunnel,
        generation,
        Instant::now() + Duration::from_secs(30),
        false,
    );
    owner.activate().unwrap();
    let (mut peer, core) = tokio::io::duplex(128);
    let mut relay = std::pin::pin!(
        transport.relay_udp(flow(generation, "127.0.0.1:443".parse().unwrap()), core)
    );
    peer.write_all(&[0, 1, 9]).await.unwrap();
    tokio::select! {
        accepted = timeout(Duration::from_secs(1), held.accepted.notified()) => accepted.unwrap(),
        result = &mut relay => panic!("relay exited before accepting a write: {result:?}"),
    }
    owner.revoke();
    let pending =
        std::future::poll_fn(|ctx| std::task::Poll::Ready(relay.as_mut().poll(ctx).is_pending()))
            .await;
    assert!(
        pending,
        "revoked flow returned before its accepted write quiesced"
    );
    timeout(Duration::from_secs(1), held.closed.notified())
        .await
        .unwrap();
    held.released.notify_one();
    assert_eq!(relay.await.unwrap_err().kind(), ErrorKind::PermissionDenied);
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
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

#[tokio::test]
async fn managed_application_rematch_routes_to_sub_rule_without_leaking_process_identity() {
    let resolver = Resolver::new(
        vec![],
        vec![],
        DnsMode::Normal,
        DomainTrie::new(),
        true,
        true,
    );
    let tunnel = Tunnel::new(Arc::new(resolver));
    let raw = meow_config::parse_raw_yaml(
        r#"
find-process-mode: off
proxies:
  - name: cor-sub-a-entry
    type: rematch
    target-sub-rule: cor-sub-a-rules
sub-rules:
  cor-sub-a-rules:
    - 'PROCESS-PATH-REGEX,owner,REJECT'
    - 'MATCH,DIRECT'
local-application-rules:
  - 'AND,((IN-TYPE,MANAGED-APPLICATION),(PROCESS-PATH-REGEX,(?-i:\A/fixture/应用\x{2c} Suite/owner\z))),cor-sub-a-entry'
rules:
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
        client.write_u8(11).await.unwrap();
        let (mut peer, _) = outbound.accept().await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 11);
        let current = tunnel.inner().stats.active_connections();
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].rule, "Match");
        assert!(current[0].rule_payload.is_empty());
        assert_eq!(
            current[0]
                .chains
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>(),
            vec!["DIRECT"]
        );
        assert!(current[0].metadata.process_path.is_empty());
        assert!(current[0].metadata.process.is_empty());
        peer.write_u8(22).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 22);
        drop(ingress);
    };
    let (_, result) = timeout(Duration::from_secs(3), async {
        tokio::join!(conversation, adapter.relay_tcp(inbound, core))
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn managed_application_rematch_evaluates_sub_rule_domains_with_process_isolation() {
    let outbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = outbound.local_addr().unwrap();
    let mut hosts = DomainTrie::new();
    hosts.insert(
        "allow.sub.test",
        HostEntry::Addresses(vec![destination.ip()]),
    );
    hosts.insert(
        "block.sub.test",
        HostEntry::Addresses(vec![destination.ip()]),
    );
    let mut resolver = Resolver::new(vec![], vec![], DnsMode::FakeIp, hosts, true, true);
    let pool = Arc::new(
        meow_dns::fakeip::Pool::new(
            "198.18.0.1/16".parse().unwrap(),
            Arc::new(meow_dns::fakeip::MemoryStore::new(32)),
        )
        .unwrap(),
    );
    let allow_fake = pool.lookup("allow.sub.test");
    let block_fake = pool.lookup("block.sub.test");
    resolver.set_fakeip_v4(pool);

    let tunnel = Tunnel::new(Arc::new(resolver));
    let raw = meow_config::parse_raw_yaml(
        r#"
find-process-mode: off
proxies:
  - name: cor-sub-a-entry
    type: rematch
    target-sub-rule: cor-sub-a-rules
    reject-missing: true
sub-rules:
  cor-sub-a-rules:
    - 'PROCESS-PATH-REGEX,owner,REJECT'
    - 'DOMAIN-SUFFIX,allow.sub.test,DIRECT'
    - 'DOMAIN-SUFFIX,block.sub.test,REJECT'
    - 'MATCH,REJECT'
local-application-rules:
  - 'AND,((IN-TYPE,MANAGED-APPLICATION),(PROCESS-PATH-REGEX,(?-i:\A/fixture/应用\x{2c} Suite/owner\z))),cor-sub-a-entry'
rules:
  - MATCH,DIRECT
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
    tunnel.update_routing_with_local_applications(
        rebuilt.proxies,
        rebuilt.rules,
        rebuilt.sub_rules,
        rebuilt.dialer_registry,
        rebuilt.local_application_rules,
    );
    tunnel.set_process_lookup_mode(ProcessLookupMode::Off);

    let generation = Uuid::new_v4();
    let (mut ingress, adapter) = ManagedApplicationIngress::prepare(
        &tunnel,
        generation,
        Instant::now() + Duration::from_secs(30),
        true,
    );
    ingress.activate().unwrap();

    // 1. Destination matched by `DOMAIN-SUFFIX,block.sub.test,REJECT` inside the
    //    sub-rule block must be rejected (closing the stream immediately without
    //    dialing outbound, and never falling back to main `MATCH,DIRECT`).
    let (mut blocked_client, blocked_core) = tokio::io::duplex(128);
    let (eof, blocked_result) = timeout(Duration::from_secs(3), async {
        tokio::join!(
            async {
                let n = blocked_client.read(&mut [0]).await.unwrap();
                drop(blocked_client);
                n
            },
            adapter.relay_tcp(
                flow(generation, SocketAddr::new(block_fake, destination.port())),
                blocked_core,
            )
        )
    })
    .await
    .unwrap();
    assert_eq!(eof, 0, "REJECT must close the client stream immediately");
    blocked_result.unwrap();
    assert!(
        timeout(Duration::from_millis(50), outbound.accept())
            .await
            .is_err(),
        "blocked sub-rule destination must not dial outbound"
    );

    // 2. Destination matched by `DOMAIN-SUFFIX,allow.sub.test,DIRECT` must dial
    //    DIRECT while ignoring the sub-rule's `PROCESS-PATH-REGEX,owner,REJECT`
    //    because `find-process-mode: off` keeps managed process identity isolated.
    let (mut client, core) = tokio::io::duplex(128);
    let allowed_flow = flow(generation, SocketAddr::new(allow_fake, destination.port()));
    let conversation = async {
        client.write_u8(33).await.unwrap();
        let (mut peer, _) = outbound.accept().await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 33);
        let current = tunnel.inner().stats.active_connections();
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].metadata.host, "allow.sub.test");
        assert_eq!(current[0].rule, "DomainSuffix");
        assert_eq!(current[0].rule_payload, "allow.sub.test");
        assert_eq!(
            current[0]
                .chains
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>(),
            vec!["DIRECT"]
        );
        assert!(current[0].metadata.process_path.is_empty());
        assert!(current[0].metadata.process.is_empty());
        peer.write_u8(44).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 44);
        drop(ingress);
    };
    let (_, result) = timeout(Duration::from_secs(3), async {
        tokio::join!(conversation, adapter.relay_tcp(allowed_flow, core))
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn managed_application_rematch_reject_missing_controls_missing_sub_rule_behavior() {
    let build_tunnel = |reject_missing: bool| {
        let resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            true,
        );
        let tunnel = Tunnel::new(Arc::new(resolver));
        let yaml = format!(
            r#"
find-process-mode: off
proxies:
  - name: cor-sub-missing-entry
    type: rematch
    target-sub-rule: cor-sub-missing-rules
    reject-missing: {reject_missing}
local-application-rules:
  - 'AND,((IN-TYPE,MANAGED-APPLICATION),(PROCESS-PATH-REGEX,(?-i:\A/fixture/应用\x{{2c}} Suite/owner\z))),cor-sub-missing-entry'
rules:
  - MATCH,DIRECT
"#
        );
        let raw = meow_config::parse_raw_yaml(&yaml).unwrap();
        let rebuilt = meow_config::rebuild_from_raw_with_resolver(
            &raw,
            Some(&tunnel.resolver_slot()),
            None,
            &Default::default(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .unwrap();
        tunnel.update_routing_with_local_applications(
            rebuilt.proxies,
            rebuilt.rules,
            rebuilt.sub_rules,
            rebuilt.dialer_registry,
            rebuilt.local_application_rules,
        );
        tunnel.set_process_lookup_mode(ProcessLookupMode::Off);
        tunnel
    };

    // With `reject-missing: true`, a missing `target-sub-rule` fails closed
    // instead of falling back to main `MATCH,DIRECT`.
    let strict_tunnel = build_tunnel(true);
    let outbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = outbound.local_addr().unwrap();
    let generation = Uuid::new_v4();
    let (mut strict_ingress, strict_adapter) = ManagedApplicationIngress::prepare(
        &strict_tunnel,
        generation,
        Instant::now() + Duration::from_secs(30),
        true,
    );
    strict_ingress.activate().unwrap();
    let (mut strict_client, strict_core) = tokio::io::duplex(128);
    let (eof, strict_result) = timeout(Duration::from_secs(3), async {
        tokio::join!(
            async {
                let n = strict_client.read(&mut [0]).await.unwrap();
                drop(strict_client);
                n
            },
            strict_adapter.relay_tcp(flow(generation, destination), strict_core)
        )
    })
    .await
    .unwrap();
    assert_eq!(
        eof, 0,
        "reject-missing: true must reject and close the stream immediately"
    );
    strict_result.unwrap();
    assert!(
        timeout(Duration::from_millis(50), outbound.accept())
            .await
            .is_err(),
        "reject-missing: true must not dial DIRECT on the main rules"
    );
    drop(strict_ingress);

    // With `reject-missing: false`, a missing `target-sub-rule` falls back
    // to main `MATCH,DIRECT`.
    let fallback_tunnel = build_tunnel(false);
    let generation = Uuid::new_v4();
    let (mut fallback_ingress, fallback_adapter) = ManagedApplicationIngress::prepare(
        &fallback_tunnel,
        generation,
        Instant::now() + Duration::from_secs(30),
        true,
    );
    fallback_ingress.activate().unwrap();
    let (mut client, core) = tokio::io::duplex(128);
    let conversation = async {
        client.write_u8(55).await.unwrap();
        let (mut peer, _) = outbound.accept().await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 55);
        peer.write_u8(66).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 66);
        drop(fallback_ingress);
    };
    let (_, result) = timeout(Duration::from_secs(3), async {
        tokio::join!(
            conversation,
            fallback_adapter.relay_tcp(flow(generation, destination), core)
        )
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
}
