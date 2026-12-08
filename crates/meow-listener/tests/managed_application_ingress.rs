#![cfg(all(
    feature = "listener-mixed",
    any(
        windows,
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    )
))]

use meow_common::{DnsMode, Network};
use meow_dns::Resolver;
use meow_listener::managed_application::{write_flow_header, ManagedApplicationListener};
use meow_listener::MixedListener;
use meow_trie::DomainTrie;
use meow_tunnel::managed_application::{CapturedFlow, ManagedApplicationIngress};
use meow_tunnel::{ProcessLookupMode, Tunnel};
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};
use uuid::Uuid;

const IMAGE: &str = "/fixture/owned, app";

fn fixture(fallback_port: u16) -> Tunnel {
    let resolver = Arc::new(Resolver::new(
        vec![],
        vec![],
        DnsMode::Normal,
        DomainTrie::new(),
        true,
        true,
    ));
    let tunnel = Tunnel::new(resolver);
    let raw = meow_config::parse_raw_yaml(&format!(
        r#"
proxies:
  - {{ name: Subscription, type: socks5, server: 127.0.0.1, port: {fallback_port} }}
local-application-rules:
  - 'AND,((IN-TYPE,MANAGED-APPLICATION),(PROCESS-PATH-REGEX,(?-i:\A/fixture/owned\x{{2c}} app\z))),DIRECT'
rules: [ 'MATCH,Subscription' ]
"#,
    ))
    .unwrap();
    let rebuilt = meow_config::rebuild_from_raw(&raw).unwrap();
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

#[tokio::test]
async fn managed_application_ingress_isolated_from_mixed_proxy() {
    timeout(Duration::from_secs(5), check_mixed_isolation())
        .await
        .unwrap();
}

async fn check_mixed_isolation() {
    let outbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = outbound.local_addr().unwrap();
    let subscription = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tunnel = fixture(subscription.local_addr().unwrap().port());
    let mixed_socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed_addr = mixed_socket.local_addr().unwrap();
    let mixed = MixedListener::new(tunnel.clone(), mixed_addr, "fixture".into());
    let mixed_task = tokio::spawn(async move { mixed.run_on(mixed_socket).await });

    let generation = Uuid::new_v4();
    let (mut ingress, adapter) = ManagedApplicationIngress::prepare(
        &tunnel,
        generation,
        Instant::now() + Duration::from_secs(30),
        true,
    );
    ingress.activate().unwrap();

    let native_socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let native_addr = native_socket.local_addr().unwrap();
    let mut managed = TcpStream::connect(native_addr).await.unwrap();
    let authorized_peer = managed.local_addr().unwrap();
    // The fixture owns this client endpoint. Production peers are checked by
    // the native host's pipe/socket authorization.
    let native = ManagedApplicationListener::new(adapter, move |stream: &TcpStream| {
        if stream.peer_addr()? == authorized_peer {
            Ok(())
        } else {
            Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "unexpected fixture peer",
            ))
        }
    });
    let (core, _) = native_socket.accept().await.unwrap();
    let outbound_task = tokio::spawn(async move {
        let (mut stream, _) = outbound.accept().await.unwrap();
        stream.write_u8(73).await.unwrap();
        let mut marker = [0];
        let _ = stream.read(&mut marker).await;
    });
    let subscription_task = tokio::spawn(async move {
        let (http, _) = subscription.accept().await.unwrap();
        let http = tokio::spawn(subscription_peer(http, destination));
        let (socks, _) = subscription.accept().await.unwrap();
        subscription_peer(socks, destination).await;
        http.await.unwrap();
    });
    let native_flow = CapturedFlow {
        generation,
        source: "127.0.0.1:36012".parse().unwrap(),
        destination,
        image_path: Some(IMAGE.into()),
    };
    let conversation = async {
        write_flow_header(&mut managed, Network::Tcp, &native_flow)
            .await
            .unwrap();
        assert_eq!(managed.read_u8().await.unwrap(), 73);
        let managed_rows = tunnel.inner().stats.active_connections();
        assert_eq!(managed_rows.len(), 1);
        assert!(managed_rows[0]
            .chains
            .iter()
            .any(|chain| chain.as_ref() == "DIRECT"));

        let mut http = TcpStream::connect(mixed_addr).await.unwrap();
        http.write_all(
            format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\nX-Process-Path: {IMAGE}\r\nX-Capture-Generation: {generation}\r\n\r\n").as_bytes()
        ).await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(http.read_u8().await.unwrap());
        }
        assert!(header.starts_with(b"HTTP/1.1 200"));
        assert_eq!(http.read_u8().await.unwrap(), 37);

        let mut socks = TcpStream::connect(mixed_addr).await.unwrap();
        socks.write_all(&[5, 1, 0]).await.unwrap();
        let mut choice = [0; 2];
        socks.read_exact(&mut choice).await.unwrap();
        assert_eq!(choice, [5, 0]);
        let SocketAddr::V4(destination) = destination else {
            panic!("fixture is IPv4")
        };
        let mut request = vec![5, 1, 0, 1];
        request.extend(destination.ip().octets());
        request.extend(destination.port().to_be_bytes());
        request.extend(IMAGE.bytes());
        // SOCKS application bytes can also look like an identity.
        socks.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        socks.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &[5, 0]);
        assert_eq!(socks.read_u8().await.unwrap(), 37);

        let rows = tunnel.inner().stats.active_connections();
        assert_eq!(rows.len(), 3);
        let subscription = rows.iter().filter(|row| {
            row.chains
                .iter()
                .any(|chain| chain.as_ref() == "Subscription")
        });
        assert_eq!(subscription.count(), 2);
        assert!(rows.iter().all(|row| row.metadata.process_path.is_empty()));
        drop(ingress);
        assert_eq!(managed.read(&mut [0]).await.unwrap(), 0);
        drop((socks, http));
    };
    let unauthorized = TcpStream::connect(native_addr).await.unwrap();
    let (foreign, _) = native_socket.accept().await.unwrap();
    assert_eq!(
        native.serve(foreign).await.unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    drop(unauthorized);
    let (_, routed) = tokio::join!(conversation, native.serve(core));
    assert_eq!(routed.unwrap_err().kind(), ErrorKind::PermissionDenied);
    mixed_task.abort();
    outbound_task.await.unwrap();
    subscription_task.await.unwrap();
}

async fn subscription_peer(mut stream: TcpStream, destination: SocketAddr) {
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await.unwrap();
    let mut requested = [0; 10];
    stream.read_exact(&mut requested).await.unwrap();
    let SocketAddr::V4(destination) = destination else {
        panic!("fixture is IPv4")
    };
    assert_eq!(&requested[..4], &[5, 1, 0, 1]);
    assert_eq!(&requested[4..8], &destination.ip().octets());
    assert_eq!(&requested[8..], &destination.port().to_be_bytes());
    stream
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0, 37])
        .await
        .unwrap();
    let mut buffer = Vec::new();
    let _ = stream.read_to_end(&mut buffer).await;
}

#[tokio::test]
async fn managed_application_ingress_rejects_bad_native_headers() {
    let subscription = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tunnel = fixture(subscription.local_addr().unwrap().port());
    let generation = Uuid::new_v4();
    let (mut owner, adapter) = ManagedApplicationIngress::prepare(
        &tunnel,
        generation,
        Instant::now() + Duration::from_secs(30),
        true,
    );
    // These duplex streams are created and retained entirely by this fixture.
    let native = ManagedApplicationListener::new(adapter, |_: &tokio::io::DuplexStream| Ok(()));
    owner.activate().unwrap();

    let mut wrong_protocol = b"MAF1".to_vec();
    wrong_protocol.extend(generation.as_bytes());
    wrong_protocol.push(255);
    let mut oversized_image = b"MAF1".to_vec();
    oversized_image.extend(generation.as_bytes());
    oversized_image.extend([6, 4, 127, 0, 0, 1, 0, 42, 4, 127, 0, 0, 1, 0, 43]);
    oversized_image.extend(u32::MAX.to_be_bytes());

    for header in [b"MAF9".as_slice(), &wrong_protocol, &oversized_image] {
        let (mut peer, core) = tokio::io::duplex(128);
        peer.write_all(header).await.unwrap();
        peer.shutdown().await.unwrap();
        assert_eq!(
            native.serve(core).await.unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    let (mut peer, core) = tokio::io::duplex(128);
    peer.write_all(b"MAF1").await.unwrap();
    peer.shutdown().await.unwrap();
    assert_eq!(
        native.serve(core).await.unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    assert!(tunnel.inner().stats.active_connections().is_empty());
}

#[tokio::test]
async fn managed_application_ingress_unknown_all_uses_subscription_and_revoke_stops_pending_dial() {
    timeout(Duration::from_secs(5), async {
        let subscription = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tunnel = fixture(subscription.local_addr().unwrap().port());
        let generation = Uuid::new_v4();
        let (mut owner, transport) = ManagedApplicationIngress::prepare(
            &tunnel,
            generation,
            Instant::now() + Duration::from_secs(30),
            false,
        );
        owner.activate().unwrap();
        let native =
            ManagedApplicationListener::new(transport, |_: &tokio::io::DuplexStream| Ok(()));
        let flow = CapturedFlow {
            generation,
            source: "127.0.0.1:36012".parse().unwrap(),
            destination: "127.0.0.2:443".parse().unwrap(),
            image_path: None,
        };
        let (mut established, established_core) = tokio::io::duplex(128);
        write_flow_header(&mut established, Network::Tcp, &flow)
            .await
            .unwrap();
        let (mut pending, pending_core) = tokio::io::duplex(128);

        let conversation = async {
            let (peer, _) = subscription.accept().await.unwrap();
            let peer = tokio::spawn(subscription_peer(peer, flow.destination));
            assert_eq!(established.read_u8().await.unwrap(), 37);
            write_flow_header(&mut pending, Network::Tcp, &flow)
                .await
                .unwrap();
            let (mut stalled, _) = subscription.accept().await.unwrap();
            let mut greeting = [0; 3];
            stalled.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            // This SOCKS dial has started, but the peer never replies.
            owner.revoke();
            assert_eq!(established.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(pending.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(stalled.read(&mut [0]).await.unwrap(), 0);
            peer.await.unwrap();
        };
        let (_, established, pending) = tokio::join!(
            conversation,
            native.serve(established_core),
            native.serve(pending_core)
        );
        assert_eq!(established.unwrap_err().kind(), ErrorKind::PermissionDenied);
        assert_eq!(pending.unwrap_err().kind(), ErrorKind::PermissionDenied);
        assert!(tunnel.statistics().active_connections().is_empty());
    })
    .await
    .unwrap();
}
