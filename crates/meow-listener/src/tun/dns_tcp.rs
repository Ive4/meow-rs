use meow_dns::server::{DnsServer, ResolverSlot};
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    resolver: ResolverSlot,
) -> io::Result<()> {
    loop {
        let length = match tokio::time::timeout(Duration::from_secs(30), stream.read_u16()).await? {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Empty DNS TCP frame",
                ))
            }
            Ok(length) => length as usize,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        };
        let mut request = vec![0; length];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut request)).await??;
        let current = resolver.read().clone();
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            DnsServer::handle_query(&request, &current),
        )
        .await?
        .map_err(|error| io::Error::other(error.to_string()))?;
        let size = u16::try_from(response.len()).map_err(io::Error::other)?;
        tokio::time::timeout(Duration::from_secs(10), async {
            stream.write_u16(size).await?;
            stream.write_all(&response).await?;
            stream.flush().await
        })
        .await??;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::DnsMode;
    use meow_dns::{new_resolver_slot, HostEntry, Resolver};
    use meow_trie::DomainTrie;
    use std::sync::Arc;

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
        let task = tokio::spawn(serve(server, slot.clone()));
        for (id, kind, last) in [(1u16, 1u16, 10u8), (2, 1, 11), (3, 28, 11)] {
            if id == 2 {
                *slot.write() = resolver(last);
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
            serve(server, slot).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
