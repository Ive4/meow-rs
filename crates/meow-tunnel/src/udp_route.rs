use std::net::{Ipv4Addr, SocketAddr};

use crate::tunnel::RoutingView;
use crate::udp::UdpDiagnostics;
use crate::{ResolvedTarget, TunnelInner};
use meow_common::{AdapterType, Metadata, ProxyPacketConn};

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
    let resolver = &routing.resolver;
    if metadata.domain_udp_target().is_none() || !resolver.has_hosts_entry(&metadata.host) {
        return Ok(false);
    }
    match resolver.resolve_ip_real(&metadata.host).await {
        Some(ip) => {
            metadata.dst_ip = Some(ip);
            Ok(true)
        }
        None => Err(meow_common::MeowError::Dns(format!(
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
    // A static hosts result is the dial target, not merely rule-scan evidence.
    // Host-first wire encoders (VMess/VLESS) would otherwise keep sending the
    // original name and let the remote resolver discard the local override.
    // The trigger must be this flow's hosts pre-scan: an ordinary resolver or
    // sniffed answer plus a stale same-name hosts table must not strip the
    // name. Classification probes BOTH keying shapes: destination-keyed
    // groups (consistent-hashing) select on `host` while one is present and
    // on `dst_ip` otherwise, so the two shapes can land on opposite members.
    // Retention is sound only when both classify local — the retained-host
    // dial then keys to the pre-probed local member, which uses `dst_ip`
    // as-is. Any other combination clears the host: the ip-keyed dial then
    // matches the post-clearing probe by construction, and no host-first
    // encoder ever sees a name that would override the hosts answer.
    if hosts_override && metadata.dst_ip.is_some() {
        let mut probe = metadata.clone();
        probe.host = Default::default();
        let post_local = crate::rules_dialer::terminal_is_local(proxy, &probe);
        let pre_local = crate::rules_dialer::terminal_is_local(proxy, metadata);
        if !(pre_local && post_local) {
            metadata.host = Default::default();
        }
    }
    let conn = inner
        .dial_udp_with_observed_retry(target, metadata, &routing.resolver, diagnostics)
        .await?;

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
