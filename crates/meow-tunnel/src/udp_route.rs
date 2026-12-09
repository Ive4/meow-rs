use std::net::{Ipv4Addr, SocketAddr};

use crate::tunnel::RoutingView;
use crate::udp::UdpDiagnostics;
use crate::{ResolvedTarget, TunnelInner};
use meow_common::{AdapterType, Metadata, ProxyPacketConn};
use meow_proxy::group::{prime_udp_selection_shape, UdpSelectionLease};

/// Resolve an explicit `hosts:` override for a name-carrying flow before the
/// rule scan. Only hosts entries pay here: fixed entries answer locally, while
/// an alias that leaves the hosts table uses the ordinary resolver pipeline —
/// the same resolution the eager UDP path used to perform. The original name
/// stays in metadata throughout rule matching.
///
/// A configured override that yields no enabled address fails the flow rather
/// than silently falling back to the overridden name. The failure is the DNS
/// lookup error/empty answer, so operators see and correct the bad alias.
pub async fn resolve_hosts_override(
    routing: &RoutingView,
    metadata: &mut Metadata,
) -> meow_common::Result<bool> {
    if metadata.domain_udp_target().is_none() {
        return Ok(false);
    }
    match routing
        .resolver
        .resolve_hosts_override(&metadata.host)
        .await
        .into_option()
    {
        None => Ok(false),
        Some(Some(ip)) => {
            metadata.dst_ip = Some(ip);
            Ok(true)
        }
        Some(None) => Err(meow_common::MeowError::Dns(format!(
            "hosts override for {} resolved no enabled address",
            metadata.host
        ))),
    }
}

/// Dial the committed route as a name when possible. If the outbound needs
/// a literal, resolve it and retry the dial without scanning the rules again.
pub async fn dial(
    inner: &TunnelInner,
    routing: &RoutingView,
    target: &ResolvedTarget,
    metadata: &mut Metadata,
    claimed: Option<SocketAddr>,
    hosts_override: bool,
    diagnostics: &UdpDiagnostics,
) -> meow_common::Result<(Box<dyn ProxyPacketConn>, SocketAddr)> {
    let proxy = &target.adapter;
    // A successful hosts override is authoritative at the terminal dial:
    // the terminal receives the override literal, never the overridden name.
    // Selection, however, is not part of the terminal shape. Clearing the
    // host before a consistent-hashing pick would re-key the flow onto the
    // override address and can move it to a different egress member. Prime
    // and pin all nested group picks with the original host-keyed metadata,
    // then clear the name only for the terminal dial that same lease
    // performs. Resolver/sniffer evidence for the same name is not override
    // provenance and never enters this branch.
    let conn = if hosts_override && metadata.dst_ip.is_some() {
        let display_host = (!metadata.host.is_empty()).then(|| metadata.host.clone());
        let mut lease = UdpSelectionLease::default();
        lease
            .dial(async {
                prime_udp_selection_shape(proxy.as_ref(), metadata).await;
                metadata.host = Default::default();
                inner
                    .dial_udp_with_observed_retry_and_host(
                        target,
                        metadata,
                        display_host,
                        &routing.resolver,
                        diagnostics,
                    )
                    .await
            })
            .await?
    } else {
        inner
            .dial_udp_with_observed_retry(target, metadata, &routing.resolver, diagnostics)
            .await?
    };

    // The DNS outbound echoes the claimed destination as the reply source.
    // A name-bound conn ignores the wildcard write address.
    let dst_addr = if proxy.adapter_type() == AdapterType::Dns {
        metadata.dns_udp_dst(claimed)
    } else {
        SocketAddr::new(
            metadata.dst_ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into()),
            metadata.dst_port,
        )
    };
    Ok((conn, dst_addr))
}
