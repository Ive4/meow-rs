//! Outbound-socket interface binding for TUN global-route mode (#375).
//!
//! In TUN global route scope (`tun.auto-route: true`, or `global`) the
//! routes into the device send *all* traffic into the TUN device — including, without countermeasures, meow's
//! own dials to proxy upstreams and DIRECT destinations, which would re-enter
//! the device and loop. The countermeasure is per-socket: every outbound
//! socket meow creates is bound to the physical interface **before**
//! `connect()`/`bind()`, so its packets take the physical route regardless of
//! the routing table. The binding is per platform:
//!
//! | Platform | Socket option | Keyed by |
//! |----------|---------------|----------|
//! | Linux | `SO_BINDTODEVICE` | interface name |
//! | macOS | `IP_BOUND_IF` / `IPV6_BOUND_IF` | interface index |
//! | Windows | `IP_UNICAST_IF` / `IPV6_UNICAST_IF` | interface index |
//!
//! The index-keyed platforms resolve the index once, at install time. An
//! interface that is destroyed and re-created under the same name gets a
//! new index, which the binding does not follow until it is re-installed
//! (a TUN listener restart).
//!
//! Loopback destinations (`127.0.0.0/8`, `::1`, and the IPv4-mapped form)
//! are left unbound on every platform (`binds_peer`): loopback traffic never
//! follows the TUN's routes — the local table (Linux), the `lo0` route
//! (macOS) and the loopback pseudo-interface (Windows) all win over them —
//! while a socket scoped to a physical interface cannot reach a loopback
//! peer at all (`EADDRNOTAVAIL` on macOS, `WSAEADDRNOTAVAIL` on Windows).
//! Every other destination is bound, multicast and link-local included:
//! unbound multicast on Linux has no main-table route and would follow the
//! device's default into the TUN, whose ingress drops it. UDP callers that
//! know their peer ([`crate::bind_udp_for_peer`]) classify that destination
//! rather than their wildcard local address.
//!
//! This module is the process-global registry for that interface, mirroring
//! the `SocketProtector` pattern in [`crate::socket_protect`]: the owners of
//! global route scope install the interface with
//! [`install_outbound_interface`], and the dial chokepoints
//! ([`crate::connect_tcp`], [`crate::bind_udp`], plus the marked-socket path
//! in `meow-proxy`) apply it to each socket.
//!
//! # Owners
//!
//! The binding is owned, not set: [`install_outbound_interface`] returns an
//! [`OutboundIfaceGuard`], and dropping the guard gives the binding up.
//! Owners can overlap — a config reload installs the *new* configuration's
//! binding before its first dial, while the old TUN listener (and its own
//! binding) is still running (issue #695) — so the registry keeps every
//! live owner in installation order and the **most recently installed live
//! owner** decides the interface:
//!
//! - installing supersedes the current owner without invalidating it;
//! - dropping the current owner hands the binding back to the newest owner
//!   still alive (or clears it when none is left), so a rejected reload
//!   restores the running listener's binding;
//! - dropping a superseded owner changes nothing, so an old listener torn
//!   down after its successor installed cannot clear or clobber the
//!   successor's binding.
//!
//! The logbook records the binding a running configuration uses, not every
//! owner: an owner counts once it is committed
//! ([`OutboundIfaceGuard::commit`], when its TUN listener is up). While the
//! newest owner is uncommitted — a reload candidate under validation —
//! nothing is recorded, so a rejected candidate leaves no entries.
//!
//! The registry itself compiles on every platform so call sites stay free of
//! `cfg` spaghetti; [`install_outbound_interface`] fails with `Unsupported`
//! on platforms where the binding syscall is not implemented, which lets
//! the TUN listener fail closed instead of starting a looping configuration.

use crate::logbook;
use std::io;
#[cfg(any(
    test,
    all(
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    )
))]
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};

/// Runtime TUN geometry attached to an [`OutboundIfaceGuard`] so Windows
/// per-socket `IP_UNICAST_IF` / `IPV6_UNICAST_IF` binding can let traffic
/// routed over non-TUN interfaces (such as Tailscale) use that interface
/// without looping back into the TUN device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundBypassContext {
    /// OS interface index of the active TUN device once created.
    /// `None` during pre-install before TUN routes exist.
    pub tun_if_index: Option<u32>,
    /// Active TUN device IPv4 subnet.
    pub tun_v4: Option<ipnet::Ipv4Net>,
    /// Active TUN device IPv6 subnet.
    pub tun_v6: Option<ipnet::Ipv6Net>,
    /// Active fake-IP IPv4 pool.
    pub fake_ip_v4: Option<ipnet::IpNet>,
    /// Active fake-IP IPv6 pool.
    pub fake_ip_v6: Option<ipnet::IpNet>,
    /// Excluded destination CIDRs allowed to remain unbound while
    /// `tun_if_index` is not yet known (pre-install phase).
    pub excluded_cidrs: Vec<ipnet::IpNet>,
}

/// One live owner of the binding.
struct Owner {
    id: u64,
    iface: Arc<str>,
    /// OS interface index, resolved when the owner installed. What the
    /// index-keyed platforms bind to; Linux binds by name.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos", target_os = "windows")),
        allow(dead_code, reason = "read only by the linux/macos/windows bind paths")
    )]
    index: u32,
    /// Optional TUN bypass geometry used by Windows smart per-socket binding.
    #[cfg_attr(
        not(any(target_os = "windows", test)),
        allow(dead_code, reason = "read only by the Windows smart-binding path")
    )]
    bypass: Option<Arc<OutboundBypassContext>>,
    /// Its configuration runs ([`OutboundIfaceGuard::commit`]).
    committed: bool,
}

/// The socket option the binding uses on this platform, for log lines.
const MECHANISM: &str = if cfg!(target_os = "macos") {
    "IP_BOUND_IF"
} else if cfg!(target_os = "windows") {
    "IP_UNICAST_IF"
} else {
    "SO_BINDTODEVICE"
};

/// Live owners in installation order; the last one is in effect. Holds at
/// most a handful of entries — one per overlapping owner (running listener,
/// in-flight reload).
static OWNERS: RwLock<Vec<Owner>> = RwLock::new(Vec::new());

/// Owner identity source. Interface names cannot identify owners: two
/// overlapping owners routinely bind the same interface.
static NEXT_OWNER_ID: AtomicU64 = AtomicU64::new(1);

/// The binding the logbook last recorded as in effect. Taken while
/// [`OWNERS`] is held, so changes record in the order they happened.
static RECORDED: Mutex<Option<Arc<str>>> = Mutex::new(None);

/// Ownership of one installation of the outbound-interface binding,
/// returned by [`install_outbound_interface`]. Dropping it gives the
/// binding up: the newest owner still alive takes over, or the binding is
/// cleared when none is left (see the [module docs](self)).
#[must_use = "dropping the guard gives the binding up immediately"]
#[derive(Debug)]
pub struct OutboundIfaceGuard {
    id: u64,
    iface: Arc<str>,
}

impl OutboundIfaceGuard {
    /// The interface this owner installed. Not necessarily the one in
    /// effect — a newer owner may have superseded it
    /// (see [`outbound_interface`]).
    pub fn interface(&self) -> &str {
        &self.iface
    }

    /// Mark this owner's configuration as running, which the logbook then
    /// records once it is the newest owner (see the [module docs](self)).
    /// Idempotent.
    pub fn commit(&self) {
        let mut owners = OWNERS.write();
        if let Some(owner) = owners.iter_mut().find(|o| o.id == self.id) {
            owner.committed = true;
        }
        settle(owners);
    }

    /// Attach runtime TUN bypass geometry to this owner so Windows
    /// per-socket binding can steer excluded or non-TUN routes onto their
    /// owning interface instead of forcing everything onto the physical default.
    pub fn set_bypass_context(&self, ctx: OutboundBypassContext) {
        let mut owners = OWNERS.write();
        if let Some(owner) = owners.iter_mut().find(|o| o.id == self.id) {
            owner.bypass = Some(Arc::new(ctx));
        }
    }
}

impl Drop for OutboundIfaceGuard {
    fn drop(&mut self) {
        let mut owners = OWNERS.write();
        let Some(pos) = owners.iter().position(|o| o.id == self.id) else {
            return;
        };
        owners.remove(pos);
        if pos == owners.len() {
            match owners.last() {
                Some(o) if *o.iface == *self.iface => {}
                Some(o) => tracing::info!(
                    "outbound interface binding restored to '{}' ({MECHANISM})",
                    o.iface
                ),
                None => tracing::info!("outbound interface binding cleared"),
            }
        }
        // A superseded owner leaving changes nothing in effect, but may have
        // been the last committed one under a candidate.
        settle(owners);
    }
}

/// Install `name` as the physical interface every subsequent outbound
/// socket binds to, superseding (not discarding) any current owner; the
/// binding lasts as long as the returned guard. Validates that the
/// interface exists by resolving its index (`if_nametoindex` on Linux and
/// macOS; on Windows `name` is the interface *alias*, e.g. `Ethernet` or
/// `Wi-Fi`). Errors with `Unsupported` on platforms where per-socket
/// binding is not implemented — callers must treat that as fatal for
/// global-route mode, not a warning. On error the registry is left
/// untouched.
pub fn install_outbound_interface(name: &str) -> io::Result<OutboundIfaceGuard> {
    if name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "outbound interface name is empty",
        ));
    }
    if name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("outbound interface name '{name}' contains a NUL byte"),
        ));
    }
    let index = interface_index(name)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("outbound interface '{name}' does not exist"),
        )
    })?;
    Ok(push_owner(Arc::from(name), index))
}

/// Resolve a NUL-free interface name to its index; `None` = no such
/// interface.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn interface_index(name: &str) -> io::Result<Option<u32>> {
    let c_name =
        std::ffi::CString::new(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `c_name` is a valid NUL-terminated string for the call.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    Ok((index != 0).then_some(index))
}

/// Resolve an interface alias (`Ethernet`, `Wi-Fi`, …) to its index;
/// `None` = no such interface.
#[cfg(target_os = "windows")]
#[allow(
    clippy::unnecessary_wraps,
    reason = "signature shared with the other platforms' interface_index"
)]
fn interface_index(name: &str) -> io::Result<Option<u32>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let alias: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `NET_LUID_LH` is a plain 64-bit union; all-zero is valid.
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    // SAFETY: `alias` is NUL-terminated UTF-16 and `luid` a valid out-pointer.
    if unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &raw mut luid) } != 0 {
        return Ok(None);
    }
    let mut index = 0u32;
    // SAFETY: both pointers reference live locals for the call.
    if unsafe { ConvertInterfaceLuidToIndex(&raw const luid, &raw mut index) } != 0 {
        return Ok(None);
    }
    Ok((index != 0).then_some(index))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn interface_index(name: &str) -> io::Result<Option<u32>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "outbound interface binding ('{name}') is not implemented on this \
             platform (Linux, macOS and Windows only; #375)"
        ),
    ))
}

/// IPv4 interface metric and default-route suitability queried from Windows IP
/// Helper (`GetIpInterfaceEntry` + `GetIfEntry2`).
#[cfg(target_os = "windows")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceV4Status {
    pub metric: u32,
    pub eligible: bool,
}

/// Query the IPv4 interface metric and whether interface `index` is suitable
/// as an auto-detected physical IPv4 default interface on Windows.
#[cfg(target_os = "windows")]
pub fn interface_v4_status(index: u32) -> Option<InterfaceV4Status> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIfEntry2, GetIpInterfaceEntry, InitializeIpInterfaceEntry, MIB_IF_ROW2,
        MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    // SAFETY: the row is plain data; `InitializeIpInterfaceEntry` then sets
    // every field to its documented default.
    let mut ip_row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: `ip_row` is a valid, exclusively borrowed row for both calls.
    let ip_ok = unsafe {
        InitializeIpInterfaceEntry(&raw mut ip_row);
        ip_row.Family = AF_INET;
        ip_row.InterfaceIndex = index;
        GetIpInterfaceEntry(&raw mut ip_row) == 0
    };
    if !ip_ok {
        return None;
    }

    // SAFETY: `MIB_IF_ROW2` is plain data; all-zero is valid and selects the
    // lookup by `InterfaceIndex` when `InterfaceLuid` is zeroed.
    let mut if_row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    if_row.InterfaceIndex = index;
    // SAFETY: `if_row` is a valid, exclusively borrowed row with
    // `InterfaceIndex` populated for `GetIfEntry2`.
    let if_ok = unsafe { GetIfEntry2(&raw mut if_row) == 0 };
    let eligible =
        if_ok && is_suitable_default_interface(if_row.Type, if_row.OperStatus, ip_row.Connected);
    Some(InterfaceV4Status {
        metric: ip_row.Metric,
        eligible,
    })
}

/// Whether a Windows interface is eligible to be auto-detected as the physical
/// IPv4 default interface. Rejects non-UP, disconnected, loopback (24),
/// proprietary virtual/TUN (53 — Wintun/Tailscale/WireGuard), and tunnel (131)
/// interfaces.
pub fn is_suitable_default_interface(if_type: u32, oper_status: i32, connected: bool) -> bool {
    #[cfg(target_os = "windows")]
    const IF_LOOPBACK: u32 =
        windows_sys::Win32::NetworkManagement::IpHelper::IF_TYPE_SOFTWARE_LOOPBACK;
    #[cfg(not(target_os = "windows"))]
    const IF_LOOPBACK: u32 = 24;

    #[cfg(target_os = "windows")]
    const IF_PROP_VIRTUAL: u32 =
        windows_sys::Win32::NetworkManagement::IpHelper::IF_TYPE_PROP_VIRTUAL;
    #[cfg(not(target_os = "windows"))]
    const IF_PROP_VIRTUAL: u32 = 53;

    #[cfg(target_os = "windows")]
    const IF_TUNNEL: u32 = windows_sys::Win32::NetworkManagement::IpHelper::IF_TYPE_TUNNEL;
    #[cfg(not(target_os = "windows"))]
    const IF_TUNNEL: u32 = 131;

    #[cfg(target_os = "windows")]
    const OPER_UP: i32 = windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    #[cfg(not(target_os = "windows"))]
    const OPER_UP: i32 = 1;

    oper_status == OPER_UP
        && connected
        && !matches!(if_type, IF_LOOPBACK | IF_PROP_VIRTUAL | IF_TUNNEL)
}

/// The IPv4 metric of interface `index`. Windows ranks competing default
/// routes by route metric **plus** this, so default-interface detection
/// needs both.
#[cfg(target_os = "windows")]
pub fn interface_metric_v4(index: u32) -> Option<u32> {
    interface_v4_status(index).map(|status| status.metric)
}

/// Register a validated interface as the newest owner.
fn push_owner(iface: Arc<str>, index: u32) -> OutboundIfaceGuard {
    let id = NEXT_OWNER_ID.fetch_add(1, Ordering::Relaxed);
    let mut owners = OWNERS.write();
    let superseded = owners.last().map(|o| Arc::clone(&o.iface));
    owners.push(Owner {
        id,
        iface: Arc::clone(&iface),
        index,
        bypass: None,
        committed: false,
    });
    drop(owners);
    match &superseded {
        Some(prev) if **prev == *iface => {
            tracing::debug!("outbound interface binding '{iface}' taken over by a new owner");
        }
        Some(prev) => tracing::info!(
            "outbound sockets bound to interface '{iface}' ({MECHANISM}; supersedes '{prev}')"
        ),
        None => tracing::info!("outbound sockets bound to interface '{iface}' ({MECHANISM})"),
    }
    // Uncommitted: nothing to record until its configuration runs.
    OutboundIfaceGuard { id, iface }
}

/// Logbook: record the binding the owners now leave in effect, if it is
/// not what was last recorded. Nothing while the newest owner is
/// uncommitted: what it binds is on trial, and what it supersedes is
/// already recorded.
fn settle(owners: parking_lot::RwLockWriteGuard<'_, Vec<Owner>>) {
    let Some(now) = in_effect(&owners) else {
        return;
    };
    let mut recorded = RECORDED.lock();
    drop(owners);
    if let Some(event) = binding_change(recorded.as_deref(), now.as_deref()) {
        event.record();
    }
    *recorded = now;
}

/// The binding `owners` leave in effect for the logbook (`Some(None)`: no
/// binding), or `None` while the newest owner is uncommitted.
fn in_effect(owners: &[Owner]) -> Option<Option<Arc<str>>> {
    match owners.last() {
        Some(owner) if !owner.committed => None,
        last => Some(last.map(|o| Arc::clone(&o.iface))),
    }
}

/// The logbook entry for the binding in effect moving from `recorded` to
/// `now`; `None` when it did not move.
fn binding_change(recorded: Option<&str>, now: Option<&str>) -> Option<logbook::Event> {
    let event = match (recorded, now) {
        (recorded, Some(now)) if recorded != Some(now) => {
            let event = logbook::event(
                logbook::kind::NETWORK_INTERFACE,
                logbook::Level::Info,
                format!("Outbound connections bind to '{now}'"),
            )
            .field("interface", now);
            match recorded {
                Some(previous) => event.field("previous", previous),
                None => event,
            }
        }
        (Some(previous), None) => logbook::event(
            logbook::kind::NETWORK_INTERFACE,
            logbook::Level::Info,
            format!("Outbound connections no longer bind to '{previous}'"),
        )
        .field("previous", previous),
        _ => return None,
    };
    Some(event)
}

/// The interface currently in effect (the newest live owner's), if any.
pub fn outbound_interface() -> Option<Arc<str>> {
    OWNERS.read().last().map(|o| Arc::clone(&o.iface))
}

/// Whether traffic to `peer` takes the physical-interface binding: every
/// destination but loopback (see the [module docs](self)), including the
/// IPv4-mapped loopback form a dual-stack socket dials.
#[cfg(all(
    not(target_env = "ohos"),
    any(test, target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub(crate) fn binds_peer(peer: IpAddr) -> bool {
    !peer.to_canonical().is_loopback()
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsBindDecision {
    /// Leave the socket unbound (loopback, or pre-install excluded CIDR).
    Unbound,
    /// Bind the socket to the chosen OS interface index.
    BindIndex(u32),
}

#[cfg(any(target_os = "windows", test))]
fn is_protected_from_bypass(peer: IpAddr, bypass: &OutboundBypassContext) -> bool {
    let in_tun_v4 = matches!(
        (peer, bypass.tun_v4),
        (IpAddr::V4(ip), Some(net)) if net.contains(&ip)
    );
    let in_tun_v6 = matches!(
        (peer, bypass.tun_v6),
        (IpAddr::V6(ip), Some(net)) if net.contains(&ip)
    );
    let in_fake_v4 = bypass.fake_ip_v4.is_some_and(|net| net.contains(&peer));
    let in_fake_v6 = bypass.fake_ip_v6.is_some_and(|net| net.contains(&peer));
    in_tun_v4 || in_tun_v6 || in_fake_v4 || in_fake_v6
}

/// Pure binding decision for Windows outbound sockets. Loopback stays unbound;
/// unspecified peers, active TUN subnets, and active fake-IP pools always fail
/// closed onto `owner_index`; once `tun_if_index` is known, non-TUN best
/// interfaces are honored and errors/`0`/`tun_if_index` fall back to
/// `owner_index`; before `tun_if_index` is known, excluded CIDRs stay unbound.
#[cfg(any(target_os = "windows", test))]
fn decide_windows_binding(
    owner_index: u32,
    peer: IpAddr,
    bypass: Option<&OutboundBypassContext>,
    best_interface: impl FnOnce(IpAddr) -> io::Result<u32>,
) -> WindowsBindDecision {
    let peer = peer.to_canonical();
    if peer.is_loopback() {
        return WindowsBindDecision::Unbound;
    }
    let Some(bypass) = bypass else {
        return WindowsBindDecision::BindIndex(owner_index);
    };
    if peer.is_unspecified() || is_protected_from_bypass(peer, bypass) {
        return WindowsBindDecision::BindIndex(owner_index);
    }
    if let Some(tun_if_index) = bypass.tun_if_index {
        match best_interface(peer) {
            Ok(best_if) if best_if != 0 && best_if != tun_if_index => {
                WindowsBindDecision::BindIndex(best_if)
            }
            _ => WindowsBindDecision::BindIndex(owner_index),
        }
    } else if bypass.excluded_cidrs.iter().any(|net| net.contains(&peer)) {
        WindowsBindDecision::Unbound
    } else {
        WindowsBindDecision::BindIndex(owner_index)
    }
}

#[cfg(target_os = "windows")]
fn best_interface_for_peer(peer: IpAddr) -> io::Result<u32> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterfaceEx;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };

    let mut best_if = 0u32;
    let status = match peer.to_canonical() {
        IpAddr::V4(ip) => {
            let mut addr = SOCKADDR_IN::default();
            addr.sin_family = AF_INET;
            addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
            // SAFETY: `SOCKADDR_IN` is `#[repr(C)]`, more strictly aligned
            // than `SOCKADDR` (4 vs 2 bytes), starts with `ADDRESS_FAMILY`,
            // and holds the initialized IPv4 fields `GetBestInterfaceEx` reads
            // when `sin_family == AF_INET`. Both `addr` and `best_if` live for
            // the duration of this synchronous call.
            unsafe { GetBestInterfaceEx((&raw const addr).cast::<SOCKADDR>(), &raw mut best_if) }
        }
        IpAddr::V6(ip) => {
            let mut addr = SOCKADDR_IN6::default();
            addr.sin6_family = AF_INET6;
            addr.sin6_addr.u.Byte = ip.octets();
            // SAFETY: `SOCKADDR_IN6` is `#[repr(C)]`, more strictly aligned
            // than `SOCKADDR` (4 vs 2 bytes), starts with `ADDRESS_FAMILY`,
            // and holds the initialized IPv6 fields `GetBestInterfaceEx` reads
            // when `sin6_family == AF_INET6`. Both `addr` and `best_if` live
            // for the duration of this synchronous call.
            unsafe { GetBestInterfaceEx((&raw const addr).cast::<SOCKADDR>(), &raw mut best_if) }
        }
    };
    if status == NO_ERROR {
        Ok(best_if)
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[cfg(all(
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
/// Apply the installed binding to a socket that will talk to `peer`,
/// leaving loopback traffic to the OS (see the [module docs](self)). No-op when
/// no binding is installed.
pub fn apply_outbound_interface_for_peer(
    socket: &socket2::Socket,
    domain: socket2::Domain,
    peer: IpAddr,
) -> io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        let Some((name, index, bypass)) = OWNERS.read().last().map(|o| {
            (
                Arc::clone(&o.iface),
                o.index,
                o.bypass.as_ref().map(Arc::clone),
            )
        }) else {
            return Ok(());
        };
        return match decide_windows_binding(index, peer, bypass.as_deref(), best_interface_for_peer)
        {
            WindowsBindDecision::Unbound => Ok(()),
            WindowsBindDecision::BindIndex(target) => bind_socket(socket, domain, &name, target),
        };
    }
    #[cfg(not(target_os = "windows"))]
    {
        if binds_peer(peer) {
            bind_installed_interface(socket, domain)?;
        }
        Ok(())
    }
}

/// Bind `socket` — created in `domain` — to the installed interface, if one
/// is installed. No-op when none is. Callers must invoke this **before**
/// `connect()`/`bind()` so the very first packet already takes the physical
/// route.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub fn apply_outbound_interface(
    socket: &socket2::Socket,
    domain: socket2::Domain,
) -> io::Result<()> {
    if let Some(policy) = crate::tcp_socket_policy::tcp_socket_policy() {
        if socket.r#type()? == socket2::Type::STREAM {
            policy.apply(socket)?;
        }
    }
    bind_installed_interface(socket, domain)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn bind_installed_interface(socket: &socket2::Socket, domain: socket2::Domain) -> io::Result<()> {
    let Some((name, index)) = OWNERS
        .read()
        .last()
        .map(|o| (Arc::clone(&o.iface), o.index))
    else {
        return Ok(());
    };
    bind_socket(socket, domain, &name, index)
}

/// Linux: `SO_BINDTODEVICE`, by name — one option covers both families.
#[cfg(target_os = "linux")]
fn bind_socket(
    socket: &socket2::Socket,
    _domain: socket2::Domain,
    name: &str,
    _index: u32,
) -> io::Result<()> {
    socket.bind_device(Some(name.as_bytes()))
}

/// macOS: `IP_BOUND_IF` on an IPv4 socket, `IPV6_BOUND_IF` on an IPv6 one.
/// The IPv6 option scopes the whole socket, so a dual-stack socket's
/// IPv4-mapped traffic is covered too.
#[cfg(target_os = "macos")]
fn bind_socket(
    socket: &socket2::Socket,
    domain: socket2::Domain,
    _name: &str,
    index: u32,
) -> io::Result<()> {
    let index = std::num::NonZeroU32::new(index);
    if domain == socket2::Domain::IPV6 {
        socket.bind_device_by_index_v6(index)
    } else {
        socket.bind_device_by_index_v4(index)
    }
}

/// Windows: `IP_UNICAST_IF` on an IPv4 socket, `IPV6_UNICAST_IF` on an IPv6
/// one. A dual-stack IPv6 socket sends its IPv4-mapped traffic by the IPv4
/// option, so an IPv6 socket gets that one as well — best effort, because
/// a v6-only socket refuses it.
#[cfg(target_os = "windows")]
fn bind_socket(
    socket: &socket2::Socket,
    domain: socket2::Domain,
    _name: &str,
    index: u32,
) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET, SOCKET_ERROR,
    };

    let raw = socket.as_raw_socket() as SOCKET;
    let set = |level: i32, option: i32, value: u32| -> io::Result<()> {
        // SAFETY: `raw` is a live socket for the duration of the borrow and
        // `value` a 4-byte option value, as both options expect.
        let ret = unsafe { setsockopt(raw, level, option, (&raw const value).cast(), 4) };
        if ret == SOCKET_ERROR {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    if domain == socket2::Domain::IPV6 {
        set(IPPROTO_IPV6, IPV6_UNICAST_IF, index)?;
        let _ = set(IPPROTO_IP, IP_UNICAST_IF, unicast_if_v4(index));
        Ok(())
    } else {
        set(IPPROTO_IP, IP_UNICAST_IF, unicast_if_v4(index))
    }
}

/// The `IP_UNICAST_IF` option value for interface `index`: the IPv4 option
/// takes the index in **network** byte order, while `IPV6_UNICAST_IF` takes
/// it in host byte order.
#[cfg(any(test, target_os = "windows"))]
const fn unicast_if_v4(index: u32) -> u32 {
    index.to_be()
}

/// Bind `socket` — created in `domain` — to the interface `name` resolved
/// **at call time** (mihomo's per-node/global `interface-name`, issue
/// #974). Unlike the owner registry, whose index resolves once at install
/// (a TUN listener's lifetime), a node-level name resolves per bind so a
/// destroyed-and-recreated interface is followed. Linux binds by name
/// (`SO_BINDTODEVICE` — the kernel resolves it); macOS and Windows
/// resolve name→index through [`interface_index`], failing closed with
/// `NotFound` when the name has no interface — a mis-typed name is an
/// error, never a silently unbound socket.
#[cfg(all(
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub(crate) fn bind_socket_to_name(
    socket: &socket2::Socket,
    domain: socket2::Domain,
    name: &str,
) -> io::Result<()> {
    // The parse layer normalizes first, but this is the last line before
    // the syscall — keep it defensive: Linux `bind_device` takes a C
    // string, so a NUL would silently truncate the name and bind the
    // *wrong* interface (spec §1.2; the same check
    // `install_outbound_interface` runs).
    let name = name.trim();
    if name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name is empty",
        ));
    }
    if name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface name '{name}' contains a NUL byte"),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let _ = domain;
        socket.bind_device(Some(name.as_bytes()))
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        let index = interface_index(name)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface '{name}' does not exist"),
            )
        })?;
        bind_socket(socket, domain, name, index)
    }
}

#[cfg(test)]
mod pure_tests {
    use super::*;

    #[test]
    fn ip_unicast_if_value_is_the_index_in_network_byte_order() {
        assert_eq!(unicast_if_v4(5).to_ne_bytes(), [0, 0, 0, 5]);
        assert_eq!(unicast_if_v4(0x0102_0304).to_ne_bytes(), [1, 2, 3, 4]);
    }

    #[test]
    fn only_loopback_peers_bypass_binding() {
        // Loopback, in every spelling a socket can be handed.
        for ip in [
            "127.0.0.1",
            "127.8.9.10",
            "127.255.255.255",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:127.1.2.3",
        ] {
            assert!(!binds_peer(ip.parse().unwrap()), "{ip}");
        }
        // Everything else keeps the binding: an unbound socket to any of
        // these could follow the TUN routes back into the device.
        for ip in [
            // Public / documentation unicast.
            "192.0.2.1",
            "8.8.8.8",
            "2001:db8::1",
            "2606:4700::1111",
            "::ffff:192.0.2.1",
            // Private and shared ranges: LAN reachability is the route
            // table's business, the binding only pins the interface.
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "fd00::1",
            // Link-local (an IPv6 one's scope travels in the SocketAddr).
            "169.254.1.1",
            "fe80::1",
            // Multicast and broadcast: unbound Linux multicast has no
            // main-table route and would be caught by the TUN default.
            "224.0.0.1",
            "224.0.0.251",
            "239.255.255.250",
            "ff01::1",
            "ff02::1",
            "ff02::fb",
            "::ffff:224.0.0.1",
            "255.255.255.255",
            // Unspecified: the fallback when a caller has no peer.
            "0.0.0.0",
            "::",
            // Not loopback despite the shape: IPv4-compatible (deprecated)
            // and NAT64 embeddings of 127.0.0.1 are ordinary IPv6.
            "::127.0.0.1",
            "64:ff9b::7f00:1",
        ] {
            assert!(binds_peer(ip.parse().unwrap()), "{ip}");
        }
    }

    fn owner(iface: &str, committed: bool) -> Owner {
        Owner {
            id: 0,
            iface: Arc::from(iface),
            index: 1,
            bypass: None,
            committed,
        }
    }

    #[test]
    fn windows_default_interface_suitability_filters_virtual_tunnel_loopback_and_down() {
        assert!(is_suitable_default_interface(6, 1, true)); // Ethernet
        assert!(is_suitable_default_interface(71, 1, true)); // Wi-Fi
        assert!(!is_suitable_default_interface(24, 1, true)); // Loopback
        assert!(!is_suitable_default_interface(53, 1, true)); // Wintun / Tailscale
        assert!(!is_suitable_default_interface(131, 1, true)); // Tunnel
        assert!(!is_suitable_default_interface(6, 2, true)); // Down
        assert!(!is_suitable_default_interface(6, 1, false)); // Disconnected
    }

    #[test]
    fn windows_smart_binding_handles_excluded_and_fail_closed_cases() {
        let physical = 4;
        let tun = 11;
        let tailscale = 17;
        let ctx = OutboundBypassContext {
            tun_if_index: Some(tun),
            tun_v4: Some("172.19.0.1/30".parse().unwrap()),
            tun_v6: Some("fdfe:dcba:9876::1/126".parse().unwrap()),
            fake_ip_v4: Some("198.18.0.0/16".parse().unwrap()),
            fake_ip_v6: Some("fdfe:2::/64".parse().unwrap()),
            excluded_cidrs: vec![
                "100.64.0.0/10".parse().unwrap(),
                "fd7a:115c:a1e0::/48".parse().unwrap(),
            ],
        };

        // Loopback stays unbound regardless of bypass context.
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(
                decide_windows_binding(physical, ip.parse().unwrap(), Some(&ctx), |_| {
                    panic!("loopback must not query best interface")
                }),
                WindowsBindDecision::Unbound,
                "{ip}"
            );
        }

        // Tailscale IPv4, MagicDNS, mapped IPv4, and IPv6 use best_if.
        for ip in [
            "100.64.0.1",
            "100.100.100.100",
            "::ffff:100.64.0.1",
            "fd7a:115c:a1e0::53",
        ] {
            assert_eq!(
                decide_windows_binding(physical, ip.parse().unwrap(), Some(&ctx), |_| Ok(
                    tailscale
                )),
                WindowsBindDecision::BindIndex(tailscale),
                "{ip}"
            );
        }

        // Public address whose best route is the TUN fails closed to physical NIC.
        assert_eq!(
            decide_windows_binding(physical, "1.1.1.1".parse().unwrap(), Some(&ctx), |_| Ok(
                tun
            )),
            WindowsBindDecision::BindIndex(physical)
        );
        // Zero interface index and lookup errors fail closed to physical NIC.
        assert_eq!(
            decide_windows_binding(physical, "100.64.0.1".parse().unwrap(), Some(&ctx), |_| Ok(
                0
            )),
            WindowsBindDecision::BindIndex(physical)
        );
        assert_eq!(
            decide_windows_binding(
                physical,
                "100.64.0.1".parse().unwrap(),
                Some(&ctx),
                |_| Err(io::Error::from_raw_os_error(1168))
            ),
            WindowsBindDecision::BindIndex(physical)
        );

        // TUN subnets, fake-IP pools (including mapped IPv4), and unspecified peers
        // never bypass to best_if.
        for ip in [
            "172.19.0.1",
            "172.19.0.2",
            "fdfe:dcba:9876::2",
            "198.18.0.5",
            "::ffff:198.18.0.5",
            "fdfe:2::42",
            "0.0.0.0",
            "::",
        ] {
            assert_eq!(
                decide_windows_binding(physical, ip.parse().unwrap(), Some(&ctx), |_| {
                    panic!("{ip} must never bypass binding")
                }),
                WindowsBindDecision::BindIndex(physical),
                "{ip}"
            );
        }

        // Pre-install (tun_if_index = None): excluded CIDRs stay unbound; others bind physical.
        let preinstall = OutboundBypassContext {
            tun_if_index: None,
            ..ctx
        };
        for ip in ["100.64.0.1", "::ffff:100.100.100.100", "fd7a:115c:a1e0::53"] {
            assert_eq!(
                decide_windows_binding(physical, ip.parse().unwrap(), Some(&preinstall), |_| {
                    panic!("pre-install must not query best interface")
                }),
                WindowsBindDecision::Unbound,
                "{ip}"
            );
        }
        assert_eq!(
            decide_windows_binding(
                physical,
                "1.1.1.1".parse().unwrap(),
                Some(&preinstall),
                |_| panic!("pre-install must not query best interface")
            ),
            WindowsBindDecision::BindIndex(physical)
        );
        assert_eq!(
            decide_windows_binding(
                physical,
                "198.18.0.5".parse().unwrap(),
                Some(&preinstall),
                |_| panic!("pre-install must not query best interface")
            ),
            WindowsBindDecision::BindIndex(physical)
        );
        // Without bypass context, non-loopback always binds physical.
        assert_eq!(
            decide_windows_binding(physical, "100.64.0.1".parse().unwrap(), None, |_| {
                panic!("missing context must not query best interface")
            }),
            WindowsBindDecision::BindIndex(physical)
        );
    }

    #[test]
    fn the_logbook_follows_the_newest_owner_once_committed() {
        let effect = |owners: &[Owner]| in_effect(owners).map(|i| i.as_deref().map(str::to_owned));
        assert_eq!(effect(&[]), Some(None));
        assert_eq!(effect(&[owner("eth0", true)]), Some(Some("eth0".into())));
        // A candidate on trial, alone or over the running owner.
        assert_eq!(effect(&[owner("wlan0", false)]), None);
        assert_eq!(effect(&[owner("eth0", true), owner("wlan0", false)]), None);
        assert_eq!(
            effect(&[owner("eth0", true), owner("wlan0", true)]),
            Some(Some("wlan0".into()))
        );
        // An uncommitted owner under the newest does not hold it back.
        assert_eq!(
            effect(&[owner("eth0", false), owner("wlan0", true)]),
            Some(Some("wlan0".into()))
        );
    }

    #[test]
    fn binding_changes_record_where_connections_bind_now() {
        let change = |recorded, now| {
            binding_change(recorded, now).map(|event| {
                let field = |key| {
                    event
                        .fields()
                        .get(key)
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                };
                (
                    event.message().to_owned(),
                    field("interface"),
                    field("previous"),
                )
            })
        };
        assert_eq!(change(None, None), None);
        assert_eq!(change(Some("eth0"), Some("eth0")), None);
        assert_eq!(
            change(None, Some("eth0")),
            Some((
                "Outbound connections bind to 'eth0'".into(),
                Some("eth0".into()),
                None
            ))
        );
        assert_eq!(
            change(Some("eth0"), Some("wlan0")),
            Some((
                "Outbound connections bind to 'wlan0'".into(),
                Some("wlan0".into()),
                Some("eth0".into())
            ))
        );
        assert_eq!(
            change(Some("eth0"), None),
            Some((
                "Outbound connections no longer bind to 'eth0'".into(),
                None,
                Some("eth0".into())
            ))
        );
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    /// The loopback interface: the only one every host is guaranteed to
    /// have, and binding to it keeps the concurrent loopback socket tests
    /// in this binary working (a made-up name would break them).
    const LO: &str = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };

    /// Id of the owner in effect — distinguishes owners that bind the same
    /// interface.
    fn current_owner() -> Option<u64> {
        OWNERS.read().last().map(|o| o.id)
    }

    fn live_owners() -> usize {
        OWNERS.read().len()
    }

    /// The binding the logbook last recorded.
    fn recorded() -> Option<String> {
        RECORDED.lock().as_deref().map(str::to_owned)
    }

    fn lo() -> OutboundIfaceGuard {
        install_outbound_interface(LO).expect("loopback must exist")
    }

    /// One test drives every case because the registry is process-global;
    /// separate `#[test]` fns would race each other.
    #[test]
    fn owners_install_apply_supersede_and_restore() {
        assert!(outbound_interface().is_none());

        // A bogus interface must be rejected and leave nothing installed.
        assert!(install_outbound_interface("no-such-iface-zz9").is_err());
        assert!(install_outbound_interface("").is_err());
        assert!(install_outbound_interface("lo0\0x").is_err());
        assert!(outbound_interface().is_none());

        // Install → apply → drop clears.
        let a = lo();
        assert_eq!(a.interface(), LO);
        assert_eq!(outbound_interface().as_deref(), Some(LO));
        assert_eq!(current_owner(), Some(a.id));
        // In effect, but recorded only once committed.
        assert_eq!(recorded(), None);
        a.commit();
        a.commit();
        assert_eq!(recorded().as_deref(), Some(LO));
        // Binding a fresh socket to loopback succeeds, in both families
        // and for both socket types.
        for domain in [socket2::Domain::IPV4, socket2::Domain::IPV6] {
            for (ty, proto) in [
                (socket2::Type::STREAM, socket2::Protocol::TCP),
                (socket2::Type::DGRAM, socket2::Protocol::UDP),
            ] {
                let socket = socket2::Socket::new(domain, ty, Some(proto)).unwrap();
                apply_outbound_interface(&socket, domain).expect("bind to loopback");
                assert_bound_to_loopback(&socket, domain);
            }
        }
        dial_chokepoints_bind_their_sockets();
        drop(a);
        assert!(outbound_interface().is_none());
        assert_eq!(live_owners(), 0);
        assert_eq!(recorded(), None);

        // A rejected candidate: never committed, it records nothing, and
        // neither does the running owner it superseded taking over again.
        let running = lo();
        running.commit();
        let candidate = lo();
        drop(candidate);
        assert_eq!(recorded().as_deref(), Some(LO));
        // The running owner leaving while a candidate is on trial records
        // nothing yet: the candidate's commit or drop settles it.
        let candidate = lo();
        drop(running);
        assert_eq!(recorded().as_deref(), Some(LO));
        drop(candidate);
        assert_eq!(recorded(), None);

        // With nothing installed, apply is a no-op.
        let socket2 = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        apply_outbound_interface(&socket2, socket2::Domain::IPV4).expect("no-op apply");
        #[cfg(target_os = "macos")]
        assert_eq!(socket2.device_index_v4().unwrap(), None);

        // Supersede, then the superseding owner leaves (a rejected reload):
        // the still-live superseded owner is back in effect, not cleared.
        let a = lo();
        let b = lo();
        assert_eq!(current_owner(), Some(b.id));
        drop(b);
        assert_eq!(current_owner(), Some(a.id));
        assert_eq!(outbound_interface().as_deref(), Some(LO));
        drop(a);
        assert!(outbound_interface().is_none());

        // Out of order (a reload restart: the new binding is installed,
        // then the old listener is torn down): dropping the superseded
        // owner is a no-op — the successor's binding survives.
        let a = lo();
        let b = lo();
        drop(a);
        assert_eq!(current_owner(), Some(b.id));
        assert_eq!(outbound_interface().as_deref(), Some(LO));
        // The superseding owner outlived its predecessor: nothing to
        // restore, so its drop clears.
        drop(b);
        assert!(outbound_interface().is_none());
        assert_eq!(live_owners(), 0);

        // Three deep, middle owner dropped first: the top stays in effect,
        // and the top leaving skips the dead middle and restores the bottom.
        let a = lo();
        let b = lo();
        let c = lo();
        drop(b);
        assert_eq!(current_owner(), Some(c.id));
        drop(c);
        assert_eq!(current_owner(), Some(a.id));
        assert_eq!(outbound_interface().as_deref(), Some(LO));
        drop(a);
        assert!(outbound_interface().is_none());

        // Three deep, unwound strictly in order.
        let a = lo();
        let b = lo();
        let c = lo();
        drop(c);
        assert_eq!(current_owner(), Some(b.id));
        drop(b);
        assert_eq!(current_owner(), Some(a.id));
        drop(a);
        assert!(outbound_interface().is_none());

        // Three deep, bottom first then top: the middle takes over.
        let a = lo();
        let b = lo();
        let c = lo();
        drop(a);
        assert_eq!(current_owner(), Some(c.id));
        drop(c);
        assert_eq!(current_owner(), Some(b.id));
        drop(b);
        assert!(outbound_interface().is_none());
        assert_eq!(live_owners(), 0);

        // A failed install while an owner is live leaves it in effect.
        let a = lo();
        assert!(install_outbound_interface("no-such-iface-zz9").is_err());
        assert_eq!(current_owner(), Some(a.id));
        assert_eq!(live_owners(), 1);
        drop(a);
        assert!(outbound_interface().is_none());
    }

    /// The dial chokepoints behind `connect_tcp` / `bind_udp`, driven with
    /// the loopback interface installed. Called from the one registry test
    /// (the chokepoints read the process-global registry), and through the
    /// `*_iface_bound` halves directly: the public entry points prefer a
    /// `SocketProtector`, which concurrent tests in this binary install.
    fn dial_chokepoints_bind_their_sockets() {
        use crate::socket_protect::{bind_udp_iface_bound, connect_tcp_iface_bound};
        use socket2::{Domain, SockRef};
        use std::net::SocketAddr;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // `bind_udp_with_opts` resolves `GLOBAL_INTERFACE_NAME` into
            // the scope at bind time — serialise against
            // `socket_protect`'s tests mutating it, and clear it for the
            // duration so a leaked name cannot steer these binds onto
            // the wrong interface (issue #974 review).
            let _state = crate::socket_protect::TEST_DIAL_STATE_LOCK.lock().await;
            let saved_global_iface = crate::socket_protect::global_interface_name();
            crate::socket_protect::set_global_interface_name(None);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let stream = connect_tcp_iface_bound(addr).await.expect("loopback dial");
            listener.accept().await.unwrap();
            assert_unbound(&SockRef::from(&stream), Domain::IPV4);

            // UDP: a wildcard socket is bound and carries a datagram.
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let wildcard: SocketAddr = "0.0.0.0:0".parse().unwrap();
            let socket = bind_udp_iface_bound(wildcard, wildcard.ip()).expect("wildcard bind");
            assert_bound_to_loopback(&SockRef::from(&socket), Domain::IPV4);
            socket
                .send_to(b"ping", receiver.local_addr().unwrap())
                .await
                .unwrap();
            let mut buf = [0u8; 8];
            let (n, _) = receiver.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");

            let wildcard6: SocketAddr = "[::]:0".parse().unwrap();
            let socket6 =
                bind_udp_iface_bound(wildcard6, wildcard6.ip()).expect("v6 wildcard bind");
            assert_bound_to_loopback(&SockRef::from(&socket6), Domain::IPV6);

            // The peer, not the wildcard local address, decides: loopback
            // peers are left unbound, everything else is bound.
            for (local, peer, bound) in [
                (wildcard, "127.0.0.1", false),
                (wildcard6, "::1", false),
                (wildcard6, "::ffff:127.0.0.1", false),
                (wildcard, "224.0.0.1", true),
                (wildcard6, "ff02::1", true),
                (wildcard, "192.0.2.1", true),
            ] {
                let socket = bind_udp_iface_bound(local, peer.parse().unwrap()).unwrap();
                let domain = if local.is_ipv4() {
                    Domain::IPV4
                } else {
                    Domain::IPV6
                };
                if bound {
                    assert_bound_to_loopback(&SockRef::from(&socket), domain);
                } else {
                    assert_unbound(&SockRef::from(&socket), domain);
                }
            }

            let pinned: SocketAddr = "127.0.0.1:0".parse().unwrap();
            let pinned_socket = bind_udp_iface_bound(pinned, pinned.ip()).expect("loopback bind");
            assert_unbound(&SockRef::from(&pinned_socket), Domain::IPV4);

            // The scope is enforced by the kernel, not just recorded: a
            // socket bound to loopback has no route to a non-loopback
            // destination (TEST-NET-1 — nothing leaves the host either way).
            #[cfg(target_os = "macos")]
            {
                let outside: SocketAddr = "192.0.2.1:9".parse().unwrap();
                let err = connect_tcp_iface_bound(outside)
                    .await
                    .expect_err("loopback-scoped socket must not reach TEST-NET-1");
                assert_eq!(err.raw_os_error(), Some(libc::ENETUNREACH), "{err}");
                let err = socket.send_to(b"x", outside).await.expect_err("scoped UDP");
                assert_eq!(err.raw_os_error(), Some(libc::ENETUNREACH), "{err}");
            }
            crate::socket_protect::set_global_interface_name(saved_global_iface.as_deref());
        });
    }

    fn assert_unbound(socket: &socket2::Socket, domain: socket2::Domain) {
        #[cfg(target_os = "macos")]
        {
            let index = if domain == socket2::Domain::IPV6 {
                socket.device_index_v6().unwrap()
            } else {
                socket.device_index_v4().unwrap()
            };
            assert_eq!(index, None);
        }
        #[cfg(target_os = "linux")]
        {
            let _ = domain;
            assert_eq!(socket.device().unwrap(), None);
        }
    }

    /// The kernel reports the binding the socket option installed.
    fn assert_bound_to_loopback(socket: &socket2::Socket, domain: socket2::Domain) {
        #[cfg(target_os = "macos")]
        {
            let want = interface_index(LO).unwrap();
            let got = if domain == socket2::Domain::IPV6 {
                socket.device_index_v6().unwrap()
            } else {
                socket.device_index_v4().unwrap()
            };
            assert_eq!(got.map(std::num::NonZeroU32::get), want);
        }
        #[cfg(target_os = "linux")]
        {
            let _ = domain;
            assert_eq!(socket.device().unwrap().as_deref(), Some(LO.as_bytes()));
        }
    }
}
