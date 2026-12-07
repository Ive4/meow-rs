use meow_common::DnsMode;
use meow_dns::server::serve_tcp_stream;
use meow_dns::{new_resolver_slot, HostEntry, Resolver};
use meow_trie::DomainTrie;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

fn resolver(last: u8) -> Arc<Resolver> {
    let mut hosts = DomainTrie::new();
    hosts.insert(
        "dns-test.example",
        HostEntry::Addresses(vec![
            [192, 0, 2, last].into(),
            format!("2001:db8::{last}").parse().unwrap(),
        ]),
    );
    Arc::new(Resolver::new(
        vec![],
        vec![],
        DnsMode::Normal,
        hosts,
        true,
        true,
    ))
}

#[tokio::test]
async fn tcp_dns_reads_the_current_resolver_for_each_frame() {
    let slot = new_resolver_slot(resolver(10));
    let (mut client, server) = tokio::io::duplex(4096);
    let budget = Arc::new(Semaphore::new(64));
    let task = tokio::spawn(serve_tcp_stream(
        server,
        Arc::clone(&slot),
        Arc::clone(&budget),
    ));
    for (id, kind, last) in [(1u16, 1u16, 10u8), (2, 1, 11), (3, 28, 11)] {
        if id == 2 {
            slot.write().resolver = resolver(last);
        }
        let mut query = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query[..2].copy_from_slice(&id.to_be_bytes());
        query.extend_from_slice(b"\x08dns-test\x07example\x00");
        query.extend_from_slice(&kind.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        client
            .write_u16(u16::try_from(query.len()).unwrap())
            .await
            .unwrap();
        for piece in query.chunks(3) {
            client.write_all(piece).await.unwrap();
        }
        let length = client.read_u16().await.unwrap();
        let mut reply = vec![0; usize::from(length)];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &id.to_be_bytes());
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1);
        if kind == 1 {
            assert!(reply.windows(4).any(|bytes| bytes == [192, 0, 2, last]));
        } else {
            let ip: std::net::Ipv6Addr = "2001:db8::11".parse().unwrap();
            assert!(reply.windows(16).any(|bytes| bytes == ip.octets()));
        }
    }
    client.shutdown().await.unwrap();
    task.await.unwrap().unwrap();

    let (mut client, server) = tokio::io::duplex(16);
    client.write_u16(0).await.unwrap();
    assert_eq!(
        serve_tcp_stream(server, slot, budget)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}
