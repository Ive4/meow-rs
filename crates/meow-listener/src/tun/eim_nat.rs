//! Endpoint-Independent Mapping (full-cone) NAT for plain built-in `DIRECT`
//! UDP flows through the TUN inbound.
//!
//! When `tun.endpoint-independent-nat` is enabled, outbound datagrams matched
//! to the built-in `DIRECT` adapter (without a per-node `interface-name`
//! override and with a concrete resolved destination address) share one host
//! UDP socket per `(client_src, dst_is_v6, dst_is_loopback, binding_target)`.
//!
//! - All destinations sharing that key reuse the same mapped external port
//!   (STUN / WebRTC / WireGuard hole punching).
//! - Unsolicited packets from external peers reaching the mapped port are
//!   delivered back to `client_src` after the TUN loop check.
//! - Fake-IP / hosts-overridden destinations record `real_dst -> client_dst`
//!   in a bounded per-mapping table so replies appear to come from the
//!   client-perceived address.
//! - Mappings are bounded ([`MAX_EIM_MAPPINGS`], LRU eviction), expire after
//!   `udp_timeout` of silence, and abort their reader tasks immediately on
//!   flush invalidation or table drop.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::debug;

use super::udp::{activity_ms, is_looping_dst, ReplyMsg, TunNets, DATAGRAM_BUF};

/// Hard cap on live EIM-NAT socket mappings per `run_udp` loop.
pub(super) const MAX_EIM_MAPPINGS: usize = 512;
/// Hard cap on `real_dst -> client_perceived_dst` entries per mapping.
const MAX_DEST_REWRITES: usize = 256;

/// Socket-sharing key: keeps IPv4/IPv6, loopback/non-loopback, and Windows
/// outbound interface targets (e.g. Tailscale vs physical NIC) isolated while
/// sharing one local UDP port across all peers on the same target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct EimKey {
    pub(super) client_src: SocketAddr,
    pub(super) dst_is_v6: bool,
    pub(super) dst_is_loopback: bool,
    pub(super) binding_target: Option<u32>,
}

impl EimKey {
    pub(super) fn new(
        client_src: SocketAddr,
        real_dst: SocketAddr,
        binding_target: Option<u32>,
    ) -> Self {
        let ip = real_dst.ip().to_canonical();
        Self {
            client_src,
            dst_is_v6: ip.is_ipv6(),
            dst_is_loopback: ip.is_loopback(),
            binding_target,
        }
    }
}

/// Bounded FIFO map of `real_dst -> client_perceived_dst`.
struct DestRewriteMap {
    map: HashMap<SocketAddr, SocketAddr>,
    order: VecDeque<SocketAddr>,
}

impl DestRewriteMap {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, real_dst: &SocketAddr) -> Option<SocketAddr> {
        self.map.get(real_dst).copied()
    }

    fn insert(&mut self, real_dst: SocketAddr, client_dst: SocketAddr) {
        if let Some(prev) = self.map.get_mut(&real_dst) {
            *prev = client_dst;
            return;
        }
        if self.map.len() >= MAX_DEST_REWRITES {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            }
        }
        self.map.insert(real_dst, client_dst);
        self.order.push_back(real_dst);
    }
}

struct EimMapping {
    socket: Arc<UdpSocket>,
    dest_rewrite: Arc<RwLock<DestRewriteMap>>,
    last_activity: Arc<AtomicU64>,
    reader: JoinHandle<()>,
}

impl Drop for EimMapping {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

struct EimState {
    generation: u64,
    mappings: HashMap<EimKey, EimMapping>,
}

type BindFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<UdpSocket>> + Send>>;
type SocketBinder = Arc<dyn Fn(std::net::IpAddr) -> BindFuture + Send + Sync>;

/// Process-local table of EIM-NAT mappings owned by one `run_udp` loop.
pub(super) struct EimNatTable {
    state: Mutex<EimState>,
    bind_lock: tokio::sync::Mutex<()>,
    udp_timeout: Duration,
    tun_if_index: Option<u32>,
    tun_net: TunNets,
    binder: SocketBinder,
}

impl EimNatTable {
    pub(super) fn new(
        generation: u64,
        udp_timeout: Duration,
        tun_if_index: Option<u32>,
        tun_net: TunNets,
    ) -> Self {
        Self::with_binder(
            generation,
            udp_timeout,
            tun_if_index,
            tun_net,
            Arc::new(|peer| Box::pin(meow_common::bind_udp_for_peer(peer))),
        )
    }

    fn with_binder(
        generation: u64,
        udp_timeout: Duration,
        tun_if_index: Option<u32>,
        tun_net: TunNets,
        binder: SocketBinder,
    ) -> Self {
        Self {
            state: Mutex::new(EimState {
                generation,
                mappings: HashMap::new(),
            }),
            bind_lock: tokio::sync::Mutex::new(()),
            udp_timeout,
            tun_if_index,
            tun_net,
            binder,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.state.lock().mappings.is_empty()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.state.lock().mappings.len()
    }

    /// Clear all live mappings (aborting every reader task via `Drop`) and
    /// advance the tracked flush generation.
    pub(super) fn invalidate_for_generation(&self, generation: u64) {
        let mut state = self.state.lock();
        state.generation = generation;
        state.mappings.clear();
    }

    /// Drop mappings that have seen neither outbound sends nor inbound replies
    /// within `udp_timeout`.
    pub(super) fn sweep_idle(&self) {
        let now = activity_ms();
        let timeout_ms = self.udp_timeout.as_millis().min(u64::MAX as u128) as u64;
        let mut state = self.state.lock();
        state.mappings.retain(|_, mapping| {
            let last = mapping.last_activity.load(Ordering::Relaxed);
            now.saturating_sub(last) < timeout_ms && !mapping.reader.is_finished()
        });
    }

    /// Send `data` from `client_src` to `real_dst` (perceived by the client as
    /// `client_dst`), creating or reusing the EIM mapping for `(client_src,
    /// family, loopback, binding_target)`.
    #[allow(
        clippy::too_many_arguments,
        reason = "single datagram dispatch carrying flow identity, flush epoch, and reply sink"
    )]
    pub(super) async fn send(
        &self,
        client_src: SocketAddr,
        client_dst: SocketAddr,
        real_dst: SocketAddr,
        data: &[u8],
        flow_generation: u64,
        reply_tx: &mpsc::Sender<ReplyMsg>,
    ) -> io::Result<()> {
        let real_dst = meow_common::canonical_socket_addr(real_dst);
        let client_dst = meow_common::canonical_socket_addr(client_dst);
        if is_looping_dst(real_dst.ip(), self.tun_net) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("EIM UDP destination {real_dst} loops back into TUN"),
            ));
        }

        let binding_target = resolve_binding_target(real_dst, self.tun_if_index, self.tun_net);
        let key = EimKey::new(client_src, real_dst, binding_target);
        let (socket, last_activity) =
            match self.lookup_live(key, flow_generation, client_dst, real_dst) {
                LookupOutcome::Hit(socket, last_activity) => (socket, last_activity),
                LookupOutcome::StaleGeneration => return Ok(()),
                LookupOutcome::Miss => {
                    let _guard = self.bind_lock.lock().await;
                    match self.lookup_live(key, flow_generation, client_dst, real_dst) {
                        LookupOutcome::Hit(socket, last_activity) => (socket, last_activity),
                        LookupOutcome::StaleGeneration => return Ok(()),
                        LookupOutcome::Miss => {
                            let bound = (self.binder)(real_dst.ip()).await?;
                            let socket = Arc::new(bound);
                            let Some(last_activity) = self.insert_mapping(
                                key,
                                flow_generation,
                                client_dst,
                                real_dst,
                                Arc::clone(&socket),
                                reply_tx.clone(),
                            ) else {
                                return Ok(());
                            };
                            (socket, last_activity)
                        }
                    }
                }
            };

        let sent = socket.send_to(data, real_dst).await?;
        if sent != data.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("short EIM UDP send to {real_dst}: {sent}/{}", data.len()),
            ));
        }
        last_activity.store(activity_ms(), Ordering::Relaxed);
        Ok(())
    }

    fn lookup_live(
        &self,
        key: EimKey,
        flow_generation: u64,
        client_dst: SocketAddr,
        real_dst: SocketAddr,
    ) -> LookupOutcome {
        let mut state = self.state.lock();
        if flow_generation < state.generation {
            return LookupOutcome::StaleGeneration;
        }
        if flow_generation > state.generation {
            state.generation = flow_generation;
            state.mappings.clear();
        }
        let Some(entry) = state.mappings.get(&key) else {
            return LookupOutcome::Miss;
        };
        if entry.reader.is_finished() {
            state.mappings.remove(&key);
            return LookupOutcome::Miss;
        }
        if client_dst != real_dst {
            entry.dest_rewrite.write().insert(real_dst, client_dst);
        }
        entry.last_activity.store(activity_ms(), Ordering::Relaxed);
        LookupOutcome::Hit(Arc::clone(&entry.socket), Arc::clone(&entry.last_activity))
    }

    fn insert_mapping(
        &self,
        key: EimKey,
        flow_generation: u64,
        client_dst: SocketAddr,
        real_dst: SocketAddr,
        socket: Arc<UdpSocket>,
        reply_tx: mpsc::Sender<ReplyMsg>,
    ) -> Option<Arc<AtomicU64>> {
        let mut state = self.state.lock();
        if flow_generation < state.generation {
            return None;
        }
        if flow_generation > state.generation {
            state.generation = flow_generation;
            state.mappings.clear();
        }
        if state.mappings.len() >= MAX_EIM_MAPPINGS {
            let victim = state
                .mappings
                .iter()
                .min_by_key(|(_, mapping)| mapping.last_activity.load(Ordering::Relaxed))
                .map(|(k, _)| *k);
            if let Some(victim) = victim {
                debug!("tun EIM UDP table full: evicting LRU mapping {victim:?}");
                state.mappings.remove(&victim);
            }
        }
        let dest_rewrite = Arc::new(RwLock::new(DestRewriteMap::new()));
        if client_dst != real_dst {
            dest_rewrite.write().insert(real_dst, client_dst);
        }
        let last_activity = Arc::new(AtomicU64::new(activity_ms()));
        let reader = tokio::spawn(read_replies(
            Arc::clone(&socket),
            key.client_src,
            Arc::clone(&dest_rewrite),
            Arc::clone(&last_activity),
            self.tun_net,
            reply_tx,
        ));
        state.mappings.insert(
            key,
            EimMapping {
                socket,
                dest_rewrite,
                last_activity: Arc::clone(&last_activity),
                reader,
            },
        );
        Some(last_activity)
    }
}

enum LookupOutcome {
    Hit(Arc<UdpSocket>, Arc<AtomicU64>),
    Miss,
    StaleGeneration,
}

async fn read_replies(
    socket: Arc<UdpSocket>,
    client_src: SocketAddr,
    dest_rewrite: Arc<RwLock<DestRewriteMap>>,
    last_activity: Arc<AtomicU64>,
    tun_net: TunNets,
    reply_tx: mpsc::Sender<ReplyMsg>,
) {
    let mut buf = vec![0u8; DATAGRAM_BUF];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, from)) => {
                let canonical_from = meow_common::canonical_socket_addr(from);
                let reply_src = dest_rewrite
                    .read()
                    .get(&canonical_from)
                    .unwrap_or(canonical_from);
                if is_looping_dst(reply_src.ip(), tun_net) {
                    debug!("tun EIM UDP: dropping looping reply from {reply_src} to {client_src}");
                    continue;
                }
                match reply_tx.try_send((buf[..n].to_vec(), reply_src, client_src)) {
                    Ok(()) => {
                        last_activity.store(activity_ms(), Ordering::Relaxed);
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        debug!(
                            "tun EIM UDP reply queue full: dropping reply to {client_src} (from {reply_src})"
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            }
            Err(e) => {
                debug!("tun EIM UDP recv error for {client_src}: {e}");
                break;
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn resolve_binding_target(
    _real_dst: SocketAddr,
    _tun_if_index: Option<u32>,
    _tun_net: TunNets,
) -> Option<u32> {
    None
}

#[cfg(target_os = "windows")]
fn resolve_binding_target(
    real_dst: SocketAddr,
    tun_if_index: Option<u32>,
    tun_net: TunNets,
) -> Option<u32> {
    let peer = real_dst.ip().to_canonical();
    if peer.is_loopback() {
        return None;
    }
    let iface = meow_common::outbound_interface()?;
    let physical_if = interface_alias_to_index(&iface)?;
    if peer.is_unspecified() || is_in_tun_subnet(peer, tun_net) {
        return Some(physical_if);
    }
    let Some(tun_if) = tun_if_index else {
        return Some(physical_if);
    };
    match best_interface_index(peer) {
        Ok(best_if) if best_if != 0 && best_if != tun_if => Some(best_if),
        _ => Some(physical_if),
    }
}

#[cfg(target_os = "windows")]
fn is_in_tun_subnet(peer: std::net::IpAddr, tun_net: TunNets) -> bool {
    match peer {
        std::net::IpAddr::V4(ip) => tun_net.v4.contains(&ip),
        std::net::IpAddr::V6(ip) => tun_net.v6.is_some_and(|net| net.contains(&ip)),
    }
}

#[cfg(target_os = "windows")]
fn interface_alias_to_index(name: &str) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let alias: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `NET_LUID_LH` is a plain 64-bit union; all-zero is valid.
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    // SAFETY: `alias` is NUL-terminated UTF-16 and `luid` is a valid out-pointer
    // for this synchronous call.
    if unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &raw mut luid) } != 0 {
        return None;
    }
    let mut index = 0u32;
    // SAFETY: both pointers reference live locals for this synchronous call.
    if unsafe { ConvertInterfaceLuidToIndex(&raw const luid, &raw mut index) } != 0 {
        return None;
    }
    (index != 0).then_some(index)
}

#[cfg(target_os = "windows")]
fn best_interface_index(peer: std::net::IpAddr) -> io::Result<u32> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterfaceEx;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };

    let mut best_if = 0u32;
    let status = match peer.to_canonical() {
        std::net::IpAddr::V4(ip) => {
            let mut addr = SOCKADDR_IN::default();
            addr.sin_family = AF_INET;
            addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
            // SAFETY: `SOCKADDR_IN` is `#[repr(C)]`, more strictly aligned
            // than `SOCKADDR` (4 vs 2 bytes), starts with `ADDRESS_FAMILY`,
            // and holds initialized IPv4 fields for `GetBestInterfaceEx`. Both
            // `addr` and `best_if` live for this synchronous call.
            unsafe { GetBestInterfaceEx((&raw const addr).cast::<SOCKADDR>(), &raw mut best_if) }
        }
        std::net::IpAddr::V6(ip) => {
            let mut addr = SOCKADDR_IN6::default();
            addr.sin6_family = AF_INET6;
            addr.sin6_addr.u.Byte = ip.octets();
            // SAFETY: `SOCKADDR_IN6` is `#[repr(C)]`, more strictly aligned
            // than `SOCKADDR` (4 vs 2 bytes), starts with `ADDRESS_FAMILY`,
            // and holds initialized IPv6 fields for `GetBestInterfaceEx`. Both
            // `addr` and `best_if` live for this synchronous call.
            unsafe { GetBestInterfaceEx((&raw const addr).cast::<SOCKADDR>(), &raw mut best_if) }
        }
    };
    if status == NO_ERROR {
        Ok(best_if)
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn test_tun_net() -> TunNets {
        TunNets {
            v4: "198.18.0.1/30".parse().unwrap(),
            v6: None,
            nat: None,
        }
    }

    fn loopback_table(timeout: Duration) -> EimNatTable {
        EimNatTable::with_binder(
            1,
            timeout,
            None,
            test_tun_net(),
            Arc::new(|peer| {
                Box::pin(async move {
                    let bind_ip = if peer.to_canonical().is_ipv6() {
                        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                    } else {
                        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                    };
                    UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await
                })
            }),
        )
    }

    #[tokio::test]
    async fn eim_reuses_same_mapped_port_and_delivers_unsolicited_peer_replies() {
        let table = loopback_table(Duration::from_secs(60));
        let (reply_tx, mut reply_rx) = mpsc::channel(8);
        let client_src: SocketAddr = "192.0.2.10:40000".parse().unwrap();

        let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = peer_a.local_addr().unwrap();
        let addr_b = peer_b.local_addr().unwrap();
        let addr_c = peer_c.local_addr().unwrap();

        // (a) Same client_src sending to peer_a and peer_b shares one mapped source port.
        table
            .send(client_src, addr_a, addr_a, b"ping-a", 1, &reply_tx)
            .await
            .unwrap();
        table
            .send(client_src, addr_b, addr_b, b"ping-b", 1, &reply_tx)
            .await
            .unwrap();
        assert_eq!(table.len(), 1);

        let mut buf = [0u8; 64];
        let (na, from_a) = tokio::time::timeout(Duration::from_secs(2), peer_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..na], b"ping-a");
        let (nb, from_b) = tokio::time::timeout(Duration::from_secs(2), peer_b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..nb], b"ping-b");
        assert_eq!(from_a, from_b, "EIM must reuse the exact same mapped port");

        // (b) Unsolicited packet from peer_c to the mapped port reaches client_src.
        peer_c.send_to(b"unsolicited", from_a).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, (b"unsolicited".to_vec(), addr_c, client_src));
    }

    #[tokio::test]
    async fn eim_dest_rewrite_restores_fake_ip_and_flush_stops_reader() {
        let table = loopback_table(Duration::from_secs(60));
        let (reply_tx, mut reply_rx) = mpsc::channel(8);
        let client_src: SocketAddr = "192.0.2.10:40001".parse().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let real_dst = peer.local_addr().unwrap();
        let fake_dst = SocketAddr::from(([198, 18, 0, 42], real_dst.port()));

        // (c) Fake-IP reply rewrites source back to client-perceived address.
        table
            .send(client_src, fake_dst, real_dst, b"hello", 1, &reply_tx)
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (n, mapped) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello");
        peer.send_to(b"world", mapped).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, (b"world".to_vec(), fake_dst, client_src));

        // (d) Flush invalidation drops the mapping and aborts its reader task.
        table.invalidate_for_generation(2);
        assert!(table.is_empty());
        // Stale generation send must be ignored without recreating a mapping.
        table
            .send(client_src, fake_dst, real_dst, b"stale", 1, &reply_tx)
            .await
            .unwrap();
        assert!(table.is_empty());

        peer.send_to(b"after-flush", mapped).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), reply_rx.recv())
                .await
                .is_err(),
            "aborted reader must not deliver replies after flush"
        );
    }

    #[test]
    fn dest_rewrite_map_is_bounded_fifo() {
        let mut map = DestRewriteMap::new();
        for i in 0..=MAX_DEST_REWRITES {
            let real = SocketAddr::from(([198, 51, 100, (i % 256) as u8], 1000 + i as u16));
            let fake = SocketAddr::from(([198, 18, 1, (i % 256) as u8], 2000 + i as u16));
            map.insert(real, fake);
        }
        assert_eq!(map.map.len(), MAX_DEST_REWRITES);
        let evicted = SocketAddr::from(([198, 51, 100, 0], 1000));
        let newest = SocketAddr::from(([198, 51, 100, 0], 1000 + MAX_DEST_REWRITES as u16));
        assert_eq!(map.get(&evicted), None);
        assert_eq!(
            map.get(&newest),
            Some(SocketAddr::from((
                [198, 18, 1, 0],
                2000 + MAX_DEST_REWRITES as u16
            )))
        );
    }
}
