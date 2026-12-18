//! Platform-specific lookup: which local process owns a given socket?
//!
//! The rule engine calls [`find_process`] for PROCESS-NAME / PROCESS-PATH /
//! UID rules. It receives the connection's local (client-side) address and
//! returns the owning process, if any. Returns `None` on platforms that are
//! not yet supported (everything except Linux, macOS and Windows).
//!
//! An embedder whose inbound can name a flow's owner itself (an Android VPN)
//! fills those `Metadata` fields before dispatch instead, and says so with
//! [`enable_inbound_process_info`].

use crate::network::Network;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::OnceLock;

/// `true` on platforms with a real [`find_process`] implementation
/// (Linux / macOS / Windows); `false` where it is a stub that always
/// returns `None`. Rule types use this to gate `should_find_process`
/// demands and `never_matches` deadness — keep the cfg set in sync with
/// the `platform` modules below when porting to a new OS.
pub const PROCESS_LOOKUP_SUPPORTED: bool = cfg!(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
));

/// Set by [`enable_inbound_process_info`].
static INBOUND_PROCESS_INFO: AtomicBool = AtomicBool::new(false);

/// Declare that this embedder's inbound fills `Metadata::process`,
/// `process_path` and/or `uid` itself before dispatch.
///
/// For platforms where [`find_process`] is a stub but the embedder can
/// still name a flow's owner: an Android VPN asks
/// `ConnectivityManager.getConnectionOwnerUid` with the app socket's
/// original 4-tuple, which only its TUN inbound sees (fake-IP handling
/// drops the original destination before rule matching). With it,
/// PROCESS-NAME / PROCESS-PATH / UID rules stay live there and match the
/// supplied fields as they are; without it they are folded dead (#625).
///
/// Liveness is decided when rules are built, so call this before the first
/// config load. One-way: rules built while it was on would stay live anyway.
pub fn enable_inbound_process_info() {
    INBOUND_PROCESS_INFO.store(true, Ordering::Relaxed);
}

/// Whether `Metadata::process` / `process_path` can ever be populated here:
/// by a native [`find_process`], or by an inbound that supplies them
/// ([`enable_inbound_process_info`]). Gates PROCESS-NAME / PROCESS-PATH
/// deadness; the demand for a native lookup stays on
/// [`PROCESS_LOOKUP_SUPPORTED`].
pub fn process_info_available() -> bool {
    PROCESS_LOOKUP_SUPPORTED || INBOUND_PROCESS_INFO.load(Ordering::Relaxed)
}

/// Whether UID rules can match here: on Linux by policy (Class B per
/// ADR-0002; the macOS lookup fills `uid` too, but the rule stays dead
/// there), or wherever an inbound supplies `uid`
/// ([`enable_inbound_process_info`]).
pub fn uid_info_available() -> bool {
    cfg!(target_os = "linux") || INBOUND_PROCESS_INFO.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessInfo {
    pub name: String,
    pub path: String,
    pub uid: Option<u32>,
}

/// Current owner evidence for a captured desktop TUN socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedProcess {
    pub pid: u32,
    pub socket: Option<u64>,
    pub process: ProcessInfo,
}

/// Resolve only an unambiguous owner from live OS tables. The ordinary
/// process lookup and its caches are independent of this evidence.
///
/// Wildcard binds (`0.0.0.0` / `::`) are never sufficient on their own, even
/// when only one wildcard UDP socket matches `local.port()`: an unconnected
/// wildcard UDP socket carries no peer address (`0.0.0.0:0` / `[::]:0` on
/// Linux/macOS, and no remote endpoint column in Windows `GetExtendedUdpTable`),
/// so accepting it on port alone would let forwarded LAN/container traffic or
/// spoofed TUN source packets inherit a local application's rules. Wildcard
/// matches therefore participate only as competing candidates alongside an
/// exact `local` endpoint match. Applications that rely on unconnected wildcard
/// UDP must use native application capture instead.
pub async fn find_managed_process(
    network: Network,
    local: SocketAddr,
    remote: SocketAddr,
) -> Option<ManagedProcess> {
    if !PROCESS_LOOKUP_SUPPORTED
        || cfg!(target_env = "ohos")
        || local.port() == 0
        || remote.port() == 0
    {
        return None;
    }
    let local = canonical_endpoint(local);
    let remote = canonical_endpoint(remote);
    tokio::task::spawn_blocking(move || platform::find_managed_process(network, local, remote))
        .await
        .ok()
        .flatten()
}

/// Resolve the local owner of an inbound loopback TCP 4-tuple (`local` = client
/// source endpoint, `remote` = accepted listener endpoint).
///
/// Unlike [`find_managed_process`], unprivileged Unix callers inspect only
/// processes owned by the current effective UID so desktop loopback listeners
/// can attribute same-user apps without root while failing closed on
/// unexpected errors for own-UID processes. Non-loopback or zero-port
/// endpoints are rejected at entry so TUN and remote traffic never enter.
pub async fn find_managed_loopback_tcp_process(
    local: SocketAddr,
    remote: SocketAddr,
) -> Option<ManagedProcess> {
    if !PROCESS_LOOKUP_SUPPORTED
        || cfg!(target_env = "ohos")
        || local.port() == 0
        || remote.port() == 0
    {
        return None;
    }
    let local = canonical_endpoint(local);
    let remote = canonical_endpoint(remote);
    if !local.ip().is_loopback() || !remote.ip().is_loopback() {
        return None;
    }
    tokio::task::spawn_blocking(move || platform::find_managed_loopback_tcp_process(local, remote))
        .await
        .ok()
        .flatten()
}

fn canonical_endpoint(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

// Wildcard binds (`exact_address == false`) stay in the candidate set so an
// overlapping wildcard socket owned by another process blocks attribution,
// while wildcard-only matches always yield `None` (anti-spoofing / TUN trust
// boundary: a wildcard socket cannot prove a packet's local source IP came
// from this host).
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn unique_owner<T: Copy + Eq>(matches: impl IntoIterator<Item = (T, bool)>) -> Option<T> {
    unique_inspected_owner(matches.into_iter().map(|owner| Ok(Some(owner))))
}

// An incomplete inspection could hide a competing owner even after a match,
// and at least one candidate must carry `exact_address == true`.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn unique_inspected_owner<T: Copy + Eq>(
    observations: impl IntoIterator<Item = Result<Option<(T, bool)>, ()>>,
) -> Option<T> {
    let mut matched = None;
    let mut exact = false;
    for observation in observations {
        let Some((candidate, exact_address)) = observation.ok()? else {
            continue;
        };
        if matched.is_some_and(|owner| owner != candidate) {
            return None;
        }
        matched = Some(candidate);
        exact |= exact_address;
    }
    if exact {
        matched
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn owner_with_image<T: Copy + Eq, I>(
    mut lookup: impl FnMut() -> Option<T>,
    image: impl FnOnce(T) -> Option<I>,
) -> Option<I> {
    let owner = lookup()?;
    let identity = image(owner)?;
    (lookup()? == owner).then_some(identity)
}

/// Look up the process that owns the socket bound to `local_addr`. `local_addr`
/// is the socket endpoint as seen by meow-rs's inbound — i.e. the client's
/// source address when it connected to the proxy listener.
///
/// An IPv4-mapped `local_addr` (`::ffff:a.b.c.d`, how a dual-stack
/// listener sees an IPv4 client) is looked up as the IPv4 address it maps,
/// which finds the client's socket whether it is an AF_INET one or an
/// AF_INET6 one connected from that address.
///
/// This is a synchronous scan of OS tables (`/proc`, `libproc`,
/// `GetExtended*Table`); callers on an async runtime should prefer
/// [`find_process_async`], which offloads it to the blocking pool.
pub fn find_process(network: Network, local_addr: SocketAddr) -> Option<ProcessInfo> {
    let local = SocketAddr::new(local_addr.ip().to_canonical(), local_addr.port());
    platform::find_process(network, local)
}

/// Async counterpart of [`find_process`]: the platform scan is synchronous
/// and can cost milliseconds on hosts with large socket tables — running it
/// on a Tokio worker stalls every task sharing that worker (issue #515).
/// Offloads to the blocking pool; the Linux impl additionally serves most
/// lookups from short-TTL caches, so the offload is usually a map hit.
pub async fn find_process_async(network: Network, local_addr: SocketAddr) -> Option<ProcessInfo> {
    match tokio::task::spawn_blocking(move || find_process(network, local_addr)).await {
        Ok(info) => info,
        Err(e) => {
            // spawn_blocking tasks are never cancelled, so a JoinError is a
            // panic in the platform scan — surface it, then report no match
            // (rules fall through as if the process were unknown).
            tracing::warn!("process lookup task failed: {e}");
            None
        }
    }
}

/// Test hook for **dependent** crates' test binaries: they build this
/// crate without `cfg(test)`, so the Linux `/proc/net` socket-table TTL
/// cache is live there — and a snapshot populated by a sibling test can
/// omit a socket the test bound moments earlier (the "passes alone,
/// fails in a full run" flake). Call once at test start to force a fresh
/// parse on every lookup. A no-op elsewhere: non-Linux platforms hold no
/// socket-table cache, and this crate's own `cfg(test)` build already
/// bypasses it.
#[doc(hidden)]
pub fn disable_socket_table_cache() {
    #[cfg(target_os = "linux")]
    platform::disable_socket_table_cache();
}

/// `find-process-mode` (mihomo compat, issue #974): when the tunnel may
/// walk the OS socket table to name a flow's owning process.
///
/// Parsed from the `find-process-mode` config key and `PATCH /configs`;
/// serialized lowercase. [`Self::Strict`] is the upstream default and
/// independent of meow-rs's top-level `strict: true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessLookupMode {
    /// Look up every eligible new inbound flow before mode dispatch, even
    /// when no rule consumes process metadata (upstream `always`).
    Always,
    /// One-shot lookup, only when the first reached rule predicate demands
    /// process metadata — upstream's `strict` lookup callback (default).
    #[default]
    Strict,
    /// Never look up; predicates evaluate against the metadata the
    /// inbound supplied (upstream `off`). Process rules still parse,
    /// compile and evaluate normally.
    Off,
}

impl ProcessLookupMode {
    /// The canonical lowercase spelling (`always` / `strict` / `off`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::Strict => "strict",
            Self::Off => "off",
        }
    }
}

impl std::fmt::Display for ProcessLookupMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ProcessLookupMode {
    type Err = String;

    /// Case-insensitive, upstream `ParseFindProcessMode`: `ALWAYS`,
    /// `Strict` and `off` all read the same.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("always") {
            Ok(Self::Always)
        } else if s.eq_ignore_ascii_case("strict") {
            Ok(Self::Strict)
        } else if s.eq_ignore_ascii_case("off") {
            Ok(Self::Off)
        } else {
            Err(format!(
                "invalid find-process-mode '{s}' (expected always, strict or off)"
            ))
        }
    }
}

impl Serialize for ProcessLookupMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ProcessLookupMode {
    /// A string value parsed like [`std::str::FromStr`]: an unsupported
    /// spelling is a hard deserialization error, not a warning — matching
    /// upstream's raw-config parse failure.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A tunnel's live [`ProcessLookupMode`], shared with its traffic ledger:
/// one relaxed `AtomicU8` behind the `Arc`. The ledger's app-lookup
/// worker rechecks it before each queued scan, so `off` suppresses even
/// scans submitted while the mode was still on.
#[derive(Debug)]
pub struct ProcessLookupPolicy(AtomicU8);

impl Default for ProcessLookupPolicy {
    /// The derived `AtomicU8` zero would read as `Always` — the mode
    /// enum's `Default` (`Strict`) is what a fresh policy must hold.
    fn default() -> Self {
        Self::new(ProcessLookupMode::default())
    }
}

impl ProcessLookupPolicy {
    pub fn new(mode: ProcessLookupMode) -> Self {
        Self(AtomicU8::new(mode as u8))
    }

    pub fn get(&self) -> ProcessLookupMode {
        match self.0.load(Ordering::Relaxed) {
            0 => ProcessLookupMode::Always,
            2 => ProcessLookupMode::Off,
            _ => ProcessLookupMode::Strict,
        }
    }

    pub fn set(&self, mode: ProcessLookupMode) {
        self.0.store(mode as u8, Ordering::Relaxed);
    }
}

/// One flow's memo of the owning-process lookup, `Arc`-shared by the
/// [`crate::Metadata`] and every clone the routing and tracking paths
/// make of it: the socket-table scan runs at most once per flow and a
/// miss is remembered too (upstream memoizes the `strict` callback's
/// result the same way).
#[derive(Debug, Default)]
pub struct FlowLookup {
    /// `None` until a scan ran; `Some(None)` records the miss.
    process: OnceLock<Option<ProcessInfo>>,
    /// Held across a scan's run-and-record so a concurrent caller waits
    /// out the in-flight walk and consumes its outcome instead of
    /// walking the socket table twice for one flow (issue #974).
    scan: tokio::sync::Mutex<()>,
}

impl FlowLookup {
    /// The flow's recorded lookup outcome — `None` while no scan ran,
    /// `Some(None)` after one found no owner.
    pub fn process_outcome(&self) -> Option<&Option<ProcessInfo>> {
        self.process.get()
    }

    /// `true` once any lookup ran, hit or miss — the demand gate then
    /// treats a process demand as no longer actionable.
    pub fn process_attempted(&self) -> bool {
        self.process.get().is_some()
    }

    /// Whether a scan is running right now — the submission lock is held
    /// and no outcome is recorded yet.
    pub fn scan_pending(&self) -> bool {
        self.process.get().is_none() && self.scan.try_lock().is_err()
    }

    /// The flow's one outcome: the recorded one if any, else `scan`'s —
    /// run while the submission lock is held so a racing caller waits
    /// and then consumes this record rather than duplicating the OS
    /// walk. If the running caller is cancelled before it records, the
    /// next waiter retries; no two walks ever run concurrently and the
    /// recorded outcome is the same for every consumer.
    pub async fn process_or_scan<F, Fut>(&self, scan: F) -> Option<ProcessInfo>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Option<ProcessInfo>>,
    {
        if let Some(outcome) = self.process.get() {
            return outcome.clone();
        }
        let _permit = self.scan.lock().await;
        if let Some(outcome) = self.process.get() {
            return outcome.clone();
        }
        let info = scan().await;
        let _ = self.process.set(info.clone());
        info
    }

    /// Wait out a pending scan and consume the recorded outcome — `None`
    /// when none was running, or it finished without recording (the
    /// caller was cancelled). For consumers that must not submit a scan
    /// of their own (the ledger's app lane): the lock handoff is what
    /// guarantees the in-flight scan's record lands first.
    pub async fn process_or_wait(&self) -> Option<ProcessInfo> {
        if let Some(outcome) = self.process.get() {
            return outcome.clone();
        }
        let _permit = self.scan.lock().await;
        self.process.get().cloned().flatten()
    }

    /// Record the outcome of the flow's one lookup; first writer wins.
    pub fn record_process(&self, info: Option<ProcessInfo>) {
        let _ = self.process.set(info);
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::unique_inspected_owner;
    use super::{
        canonical_endpoint, owner_with_image, unique_owner, ManagedProcess, Network, ProcessInfo,
        SocketAddr,
    };
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::fs;
    use std::io::Read;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant};
    use tracing::trace;

    /// Set by the crate-level `disable_socket_table_cache` test hook. A
    /// dependent crate's test binary builds this module without
    /// `cfg(test)`, so the real `SOCK_TABLES` TTL path below would be live
    /// and a snapshot populated by a sibling test can omit a socket the
    /// test bound moments earlier — the dependent-crate full-run flake.
    static DISABLE_TABLE_CACHE: AtomicBool = AtomicBool::new(false);

    /// Backs [`super::disable_socket_table_cache`]. Relaxed is sufficient:
    /// the flag is monotonic (never re-set to false) and every reader is
    /// ordered after the test's store anyway — same-thread program order
    /// for the sync tests, spawn's synchronize-with edge for
    /// `find_process_async`.
    pub fn disable_socket_table_cache() {
        DISABLE_TABLE_CACHE.store(true, Ordering::Relaxed);
    }

    /// Short-TTL caches bounding the synchronous /proc work (issue #515).
    ///
    /// - `SOCK_TABLES`: one parsed `/proc/net/{tcp,tcp6,udp,udp6}` shared by
    ///   every lookup within `TABLE_TTL`, so a burst of concurrent
    ///   connections pays for a single scan instead of one scan each.
    /// - `INODE_MAP`: the `/proc/<pid>/fd` walk is the expensive half; cached
    ///   per inode for `INODE_TTL`.
    ///
    /// Staleness contract: a hit reports the owner of the endpoint as of at
    /// most TTL ago. The misattribution vector is ephemeral-port reuse —
    /// within `TABLE_TTL` a re-bound port can map to the *closed* socket's
    /// inode, so `INODE_MAP` then returns the previous owner for up to
    /// ~100 ms (sockfs inode numbers are monotonic and never recycled, so
    /// the inode→pid entry itself stays accurate while the inode lives).
    /// A transient `/proc/<pid>/fd` read failure caches `None` for
    /// `INODE_TTL`, suppressing attribution for up to 1 s.
    #[cfg(not(test))]
    const TABLE_TTL: Duration = Duration::from_millis(100);
    const INODE_TTL: Duration = Duration::from_secs(1);
    /// Bound on cached inode entries; cleared wholesale past this so a host
    /// with extreme socket churn cannot grow the map without bound.
    const INODE_CACHE_CAP: usize = 4096;

    /// port → list of (local addr, inode, uid). Keyed by port because the
    /// target port filters nearly every row out before address matching.
    type SockTable = HashMap<u16, Vec<(IpAddr, u64, u32)>>;

    #[cfg(not(test))]
    struct CachedTable {
        at: Instant,
        map: std::sync::Arc<SockTable>,
    }

    /// inode → (cached at, lookup result) — `None` caches a miss so a
    /// short-lived socket's vanished inode isn't re-scanned every TTL.
    type InodeCache = HashMap<u64, (Instant, Option<(u32, String, String)>)>;

    /// Slots indexed `[network as usize][is_ipv6 as usize]`.
    #[cfg(not(test))]
    static SOCK_TABLES: OnceLock<Mutex<[[Option<CachedTable>; 2]; 2]>> = OnceLock::new();
    static INODE_MAP: OnceLock<Mutex<InodeCache>> = OnceLock::new();

    pub fn find_process(network: Network, local: SocketAddr) -> Option<ProcessInfo> {
        let (table_idx, v4, v6) = match network {
            Network::Tcp => (0, "/proc/net/tcp", "/proc/net/tcp6"),
            Network::Udp => (1, "/proc/net/udp", "/proc/net/udp6"),
        };
        // An AF_INET6 socket on an IPv4 address (a client of a dual-stack
        // listener that opened one, as Java does by default) is listed in
        // the IPv6 table, under the IPv4-mapped address.
        let tables: &[(&str, bool)] = if local.is_ipv4() {
            &[(v4, false), (v6, true)]
        } else {
            &[(v6, true)]
        };

        let (inode, uid) = tables.iter().find_map(|&(path, ipv6)| {
            sock_table(table_idx, path, ipv6)
                .get(&local.port())
                .into_iter()
                .flatten()
                .find(|(addr, _, _)| addr_matches(*addr, local.ip()))
                .map(|(_, inode, uid)| (*inode, *uid))
        })?;
        trace!(inode, uid, "process_lookup: matched /proc/net entry");
        let (_pid, name, exe) = find_pid_by_inode_cached(inode)?;
        Some(ProcessInfo {
            name,
            path: exe,
            uid: Some(uid),
        })
    }

    fn resolve_managed_pid((inode, uid, pid): (u64, u32, u32)) -> Option<ManagedProcess> {
        let path = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let name = path.file_name()?.to_str()?.to_owned();
        let path = path.to_str()?;
        if path.ends_with(" (deleted)") {
            return None;
        }
        Some(ManagedProcess {
            pid,
            socket: Some(inode),
            process: ProcessInfo {
                name,
                path: path.to_owned(),
                uid: Some(uid),
            },
        })
    }

    pub fn find_managed_process(
        network: Network,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<ManagedProcess> {
        owner_with_image(
            || {
                let (inode, uid) = live_socket(network, local, remote)?;
                Some((inode, uid, unique_pid_for_socket(inode)?))
            },
            resolve_managed_pid,
        )
    }

    pub fn find_managed_loopback_tcp_process(
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<ManagedProcess> {
        // SAFETY: `geteuid()` is always safe to call and has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if euid == 0 {
            return find_managed_process(Network::Tcp, local, remote);
        }
        owner_with_image(
            || {
                let (inode, uid) = live_socket(Network::Tcp, local, remote)?;
                if uid != euid {
                    return None;
                }
                Some((inode, uid, unique_pid_for_loopback_socket(inode, euid)?))
            },
            resolve_managed_pid,
        )
    }

    fn live_socket(network: Network, local: SocketAddr, remote: SocketAddr) -> Option<(u64, u32)> {
        let (v4, v6) = match network {
            Network::Tcp => ("/proc/net/tcp", "/proc/net/tcp6"),
            Network::Udp => ("/proc/net/udp", "/proc/net/udp6"),
        };
        let ipv6 = fs::read_to_string(v6).ok()?;
        let ipv4 = if local.is_ipv4() {
            fs::read_to_string(v4).ok()?
        } else {
            String::new()
        };
        let rows = ipv4
            .lines()
            .skip(1)
            .map(|line| (line, false))
            .chain(ipv6.lines().skip(1).map(|line| (line, true)));
        unique_owner(
            rows.filter_map(|(line, ipv6)| managed_row(line, ipv6, network, local, remote)),
        )
        .filter(|(inode, _)| *inode != 0)
    }

    fn managed_row(
        line: &str,
        ipv6: bool,
        network: Network,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<((u64, u32), bool)> {
        let mut columns = line.split_whitespace();
        let bound = parse_endpoint(columns.nth(1)?, ipv6)?;
        if bound.port() != local.port() || !addr_matches(bound.ip(), local.ip()) {
            return None;
        }
        let peer = canonical_endpoint(parse_endpoint(columns.next()?, ipv6)?);
        if peer != remote
            && !(network == Network::Udp && peer.port() == 0 && peer.ip().is_unspecified())
        {
            return None;
        }
        let uid = columns.nth(4)?.parse().ok()?;
        let inode = columns.nth(1)?.parse().ok()?;
        Some(((inode, uid), canonical_endpoint(bound) == local))
    }

    fn parse_endpoint(text: &str, ipv6: bool) -> Option<SocketAddr> {
        let (ip, port) = text.split_once(':')?;
        let ip = if ipv6 {
            parse_hex_ipv6(ip)?
        } else {
            parse_hex_ipv4(ip)?
        };
        Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
    }

    fn unique_pid_for_socket(inode: u64) -> Option<u32> {
        if !proc_processes_visible(&fs::read_to_string("/proc/self/mountinfo").ok()?) {
            return None;
        }
        unique_pid_in_proc(std::path::Path::new("/proc"), inode)
    }

    fn unique_pid_for_loopback_socket(inode: u64, euid: u32) -> Option<u32> {
        if !proc_mount_valid(&fs::read_to_string("/proc/self/mountinfo").ok()?, true) {
            return None;
        }
        unique_pid_in_proc_filtered(std::path::Path::new("/proc"), inode, Some(euid))
    }

    fn unique_pid_in_proc(root: &std::path::Path, inode: u64) -> Option<u32> {
        unique_pid_in_proc_filtered(root, inode, None)
    }

    fn unique_pid_in_proc_filtered(
        root: &std::path::Path,
        inode: u64,
        required_uid: Option<u32>,
    ) -> Option<u32> {
        use std::os::unix::fs::MetadataExt;

        let needle = format!("socket:[{inode}]");
        unique_inspected_owner(fs::read_dir(root).ok()?.map(|entry| {
            let entry = entry.map_err(|_| ())?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                return Ok(None);
            };
            let proc_path = entry.path();
            if let Some(uid) = required_uid {
                match fs::metadata(&proc_path) {
                    Ok(meta) if meta.uid() != uid => return Ok(None),
                    Ok(_) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        return Ok(None);
                    }
                    Err(_) => return Err(()),
                }
            }
            Ok(process_holds_socket(&proc_path, &needle)?.then_some((pid, true)))
        }))
    }

    fn proc_processes_visible(mountinfo: &str) -> bool {
        proc_mount_valid(mountinfo, false)
    }

    fn proc_mount_valid(mountinfo: &str, allow_hidepid: bool) -> bool {
        let mut found = false;
        for (mount, filesystem) in mountinfo.lines().filter_map(|line| line.split_once(" - ")) {
            let mut fields = mount.split_whitespace();
            let root = fields.nth(3);
            if fields.next() != Some("/proc") {
                continue;
            }
            let mut filesystem = filesystem.split_whitespace();
            if root != Some("/") || filesystem.next() != Some("proc") {
                return false;
            }
            let hidden = !allow_hidepid
                && fields
                    .next()
                    .into_iter()
                    .chain(filesystem.nth(1))
                    .any(|options| {
                        options.split(',').any(|option| {
                            option
                                .strip_prefix("hidepid=")
                                .is_some_and(|value| !matches!(value, "0" | "off"))
                        })
                    });
            if hidden {
                return false;
            }
            found = true;
        }
        found
    }

    fn process_holds_socket(process: &std::path::Path, needle: &str) -> Result<bool, ()> {
        let Some(tasks) = task_ids(process)? else {
            return Ok(false);
        };
        let task_dir = process.join("task");
        let mut found = false;
        // A task can unshare its FD table. Inspect the entire thread group
        // and report one process owner even if several of its tasks match.
        for tid in &tasks {
            let fds = fs::read_dir(task_dir.join(tid).join("fd")).map_err(|_| ())?;
            for fd in fds {
                match fs::read_link(fd.map_err(|_| ())?.path()) {
                    Ok(link) => found |= link.as_os_str() == needle,
                    // A vanished descriptor has no target to inspect.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(()),
                }
            }
        }
        match task_ids(process)? {
            Some(current) if current == tasks => Ok(found),
            None => Ok(false),
            // A changed list cannot establish coverage of all live task tables.
            Some(_) => Err(()),
        }
    }

    fn task_ids(process: &std::path::Path) -> Result<Option<Vec<std::ffi::OsString>>, ()> {
        let entries = match fs::read_dir(process.join("task")) {
            Ok(entries) => entries,
            // A missing task directory alone does not prove the group exited:
            // the group leader may have exited before its worker threads.
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && fs::symlink_metadata(process)
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(_) => return Err(()),
        };
        let mut ids = entries
            .map(|entry| entry.map(|entry| entry.file_name()).map_err(|_| ()))
            .collect::<Result<Vec<_>, _>>()?;
        if ids.is_empty() {
            return Err(());
        }
        ids.sort_unstable();
        Ok(Some(ids))
    }

    #[cfg(test)]
    fn mock_fd_table(root: &std::path::Path, location: &str, socket: bool) {
        let dir = root.join(location);
        fs::create_dir_all(&dir).unwrap();
        if socket {
            std::os::unix::fs::symlink("socket:[551]", dir.join("3")).unwrap();
        }
    }

    #[cfg(test)]
    #[test]
    fn managed_lookup_finds_a_socket_held_only_by_a_nonleader_task() {
        let proc = tempfile::tempdir().unwrap();
        mock_fd_table(proc.path(), "41/fd", false);
        mock_fd_table(proc.path(), "41/task/41/fd", false);
        mock_fd_table(proc.path(), "41/task/42/fd", true);
        assert_eq!(unique_pid_in_proc(proc.path(), 551), Some(41));
    }

    #[cfg(test)]
    #[test]
    fn managed_lookup_rejects_an_apparent_owner_when_a_nonleader_competes() {
        let proc = tempfile::tempdir().unwrap();
        mock_fd_table(proc.path(), "41/fd", true);
        mock_fd_table(proc.path(), "41/task/41/fd", true);
        mock_fd_table(proc.path(), "60/fd", false);
        mock_fd_table(proc.path(), "60/task/60/fd", false);
        mock_fd_table(proc.path(), "60/task/61/fd", true);
        assert_eq!(unique_pid_in_proc(proc.path(), 551), None);
    }

    #[cfg(test)]
    #[test]
    fn managed_lookup_deduplicates_threads_and_rejects_incomplete_task_coverage() {
        let proc = tempfile::tempdir().unwrap();
        mock_fd_table(proc.path(), "41/fd", true);
        mock_fd_table(proc.path(), "41/task/41/fd", true);
        mock_fd_table(proc.path(), "41/task/42/fd", true);
        assert_eq!(unique_pid_in_proc(proc.path(), 551), Some(41));

        let task = proc.path().join("41/task/43");
        fs::create_dir(&task).unwrap();
        assert_eq!(unique_pid_in_proc(proc.path(), 551), None);
        fs::write(task.join("fd"), "").unwrap();
        assert_eq!(unique_pid_in_proc(proc.path(), 551), None);
    }

    #[cfg(test)]
    #[test]
    fn managed_lookup_rejects_a_proc_mount_that_hides_processes() {
        assert!(proc_processes_visible(
            "36 24 0:32 / /proc rw - proc proc rw,hidepid=off"
        ));
        assert!(!proc_processes_visible(
            "36 24 0:32 / /proc rw - proc proc rw,hidepid=2"
        ));
        assert!(!proc_processes_visible(
            "36 24 0:32 /1 /proc rw - proc proc rw"
        ));
    }

    #[cfg(test)]
    #[test]
    fn managed_proc_rows_distinguish_peers_and_reject_overlapping_sockets() {
        let local = "127.0.0.1:40000".parse().unwrap();
        let remote = "203.0.113.9:53".parse().unwrap();
        let selected = "0: 0100007F:9C40 097100CB:0035 01 0:0 0:0 0 1000 0 31";
        let different_peer = "1: 0100007F:9C40 087100CB:0035 01 0:0 0:0 0 1000 0 32";
        let wildcard = "2: 00000000:9C40 00000000:0000 07 0:0 0:0 0 1000 0 42";
        let select = |rows: &[&str]| {
            unique_owner(
                rows.iter()
                    .filter_map(|line| managed_row(line, false, Network::Udp, local, remote)),
            )
        };
        assert_eq!(select(&[different_peer, selected]), Some((31, 1000)));
        assert_eq!(select(&[different_peer, selected, wildcard]), None);
        assert_eq!(select(&[wildcard]), None);
    }

    /// Return the socket table for `(network, family)`, refreshing it from
    /// /proc when the cached snapshot is older than `TABLE_TTL`. The map is
    /// `Arc`-shared so a hit clones a pointer, not the table. A failed read
    /// caches an empty table so the TTL also bounds retry pressure on a
    /// host where /proc is unreadable (lookups report "no process", same
    /// observable result as before).
    fn sock_table(idx: usize, path: &str, ipv6: bool) -> Arc<SockTable> {
        // Unit tests bind fresh sockets and look them up immediately — a
        // TTL'd snapshot taken by a parallel test would be racy, so test
        // builds always re-parse.
        #[cfg(test)]
        {
            let _ = idx;
            Arc::new(parse_proc_net(path, ipv6).unwrap_or_default())
        }
        #[cfg(not(test))]
        {
            if DISABLE_TABLE_CACHE.load(Ordering::Relaxed) {
                return Arc::new(parse_proc_net(path, ipv6).unwrap_or_default());
            }
            let tables = SOCK_TABLES.get_or_init(|| Mutex::new(Default::default()));
            let mut guard = tables.lock();
            let slot = &mut guard[idx][usize::from(ipv6)];
            let stale = slot.as_ref().is_none_or(|t| t.at.elapsed() > TABLE_TTL);
            if stale {
                *slot = Some(CachedTable {
                    at: Instant::now(),
                    map: Arc::new(parse_proc_net(path, ipv6).unwrap_or_default()),
                });
            }
            Arc::clone(&slot.as_ref().expect("slot just populated").map)
        }
    }

    /// Parse a `/proc/net/{tcp,udp}{,6}` table into a port-keyed map.
    /// Returns `None` when the file cannot be read at all (treated as a
    /// lookup miss, same as before — the caller reports "no process").
    pub(crate) fn parse_proc_net(path: &str, ipv6: bool) -> Option<SockTable> {
        let mut buf = String::new();
        fs::File::open(path).ok()?.read_to_string(&mut buf).ok()?;
        let mut map = SockTable::new();
        // Header is the first line; data starts on line 2.
        for line in buf.lines().skip(1) {
            // local_address is col 1, uid col 7, inode col 9 for the
            // tcp/udp tables.
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let local = cols[1];
            let Some((addr_hex, port_hex)) = local.split_once(':') else {
                continue;
            };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            let Some(addr) = (if ipv6 {
                parse_hex_ipv6(addr_hex)
            } else {
                parse_hex_ipv4(addr_hex)
            }) else {
                continue;
            };
            let (Ok(uid), Ok(inode)) = (cols[7].parse::<u32>(), cols[9].parse::<u64>()) else {
                continue;
            };
            // Kernel-owned TIME_WAIT sockets have inode 0 and no `/proc/*/fd`
            // owner — skipping avoids full `/proc/*/fd` scans and shadowing
            // active sockets that reused the port.
            if inode == 0 {
                continue;
            }
            map.entry(port).or_default().push((addr, inode, uid));
        }
        Some(map)
    }

    pub(crate) fn find_pid_by_inode_cached(inode: u64) -> Option<(u32, String, String)> {
        let cache = INODE_MAP.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some((at, cached)) = cache.lock().get(&inode) {
            if at.elapsed() <= INODE_TTL {
                return cached.clone();
            }
        }
        // Walk outside the lock: a concurrent miss may duplicate one scan,
        // which beats serializing every lookup behind the /proc/*/fd
        // traversal (the expensive half the cache exists to amortize).
        let found = find_pid_by_inode(inode);
        let mut guard = cache.lock();
        if guard.len() >= INODE_CACHE_CAP {
            guard.clear();
        }
        guard.insert(inode, (Instant::now(), found.clone()));
        found
    }

    fn parse_hex_ipv4(s: &str) -> Option<IpAddr> {
        // /proc/net/tcp formats `in_addr.s_addr` as a native-endian 32-bit hex
        // word (e.g. "0100007F" on little-endian, "7F000001" on big-endian).
        if s.len() != 8 {
            return None;
        }
        let v = u32::from_str_radix(s, 16).ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(v.to_ne_bytes())))
    }

    fn parse_hex_ipv6(s: &str) -> Option<IpAddr> {
        if s.len() != 32 {
            return None;
        }
        // Four 32-bit native-endian groups.
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word_hex = &s[i * 8..(i + 1) * 8];
            let word = u32::from_str_radix(word_hex, 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    }

    fn addr_matches(found: IpAddr, target: IpAddr) -> bool {
        if found == target {
            return true;
        }
        // Kernel often reports the wildcard address (0.0.0.0 / ::) or the
        // IPv4-mapped form when the socket was opened on IPv6. Accept those.
        match (found, target) {
            (IpAddr::V4(f), _) if f.is_unspecified() => true,
            (IpAddr::V6(f), _) if f.is_unspecified() => true,
            (IpAddr::V6(f), IpAddr::V4(t)) => f.to_ipv4_mapped() == Some(t),
            _ => false,
        }
    }

    fn find_pid_by_inode(inode: u64) -> Option<(u32, String, String)> {
        let needle = format!("socket:[{inode}]");
        for entry in fs::read_dir("/proc").ok()?.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let fd_dir: PathBuf = entry.path().join("fd");
            let Ok(rd) = fs::read_dir(&fd_dir) else {
                continue;
            };
            for fd in rd.flatten() {
                if let Ok(link) = fs::read_link(fd.path()) {
                    if link.to_string_lossy() == needle {
                        let exe_link = fs::read_link(entry.path().join("exe")).ok();
                        // `/proc/<pid>/comm` is truncated to TASK_COMM_LEN-1 = 15
                        // chars, which mangles long binary names (e.g. cargo test
                        // harnesses like `meow_tunnel-<16hex>`). Prefer the
                        // basename of `/proc/<pid>/exe` and fall back to comm only
                        // when exe is unreadable (kernel threads, perm denied).
                        let name = exe_link
                            .as_ref()
                            .and_then(|p| p.file_name())
                            .map(|s| s.to_string_lossy().into_owned())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| {
                                fs::read_to_string(entry.path().join("comm"))
                                    .unwrap_or_default()
                                    .trim()
                                    .to_string()
                            });
                        let exe = exe_link
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        return Some((pid, name, exe));
                    }
                }
            }
        }
        None
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{owner_with_image, unique_owner, ManagedProcess, Network, ProcessInfo, SocketAddr};
    use libproc::libproc::bsd_info::BSDInfo;
    use libproc::libproc::file_info::{
        pidfdinfo, ListFDs, PIDFDInfoFlavor, ProcFDInfo, ProcFDType,
    };
    use libproc::libproc::net_info::{SocketFDInfo, SocketInfoKind};
    use libproc::libproc::proc_pid::{listpidinfo, pidinfo, pidpath};
    use libproc::processes::{pids_by_type, ProcFilter};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use tracing::trace;

    /// `sys/proc.h` `SZOMB` (`5`): process has exited and awaits `wait`.
    ///
    /// On macOS, unreaped zombies still appear in `pids_by_type(ProcFilter::All)`
    /// and still respond `0` to `libc::kill(pid, 0)`, even though `proc_pidinfo`
    /// fails with `ESRCH` or reports `pbi_status == DARWIN_SZOMB`.
    const DARWIN_SZOMB: u32 = 5;

    pub fn find_process(network: Network, local: SocketAddr) -> Option<ProcessInfo> {
        let pids = pids_by_type(ProcFilter::All).ok()?;
        for pid in pids {
            if pid == 0 {
                continue;
            }
            let pid = pid as i32;
            let Ok(info) = pidinfo::<BSDInfo>(pid, 0) else {
                continue;
            };
            let Some(fds) = pid_fds(pid, info.pbi_nfiles as usize) else {
                continue;
            };
            for fd in fds {
                if fd.proc_fdtype != ProcFDType::Socket as u32 {
                    continue;
                }
                let Ok(sfd) = pidfdinfo::<SocketFDInfo>(pid, fd.proc_fd) else {
                    continue;
                };
                let sinfo = sfd.psi.soi_proto;
                let kind = SocketInfoKind::from(sfd.psi.soi_kind);
                if !matches_socket(network, local, kind, &sinfo) {
                    continue;
                }
                trace!(pid, "process_lookup: matched socket via libproc");
                let path = resolve_pid_path(pid).unwrap_or_default();
                let name = path.rsplit('/').next().unwrap_or_default().to_string();
                return Some(ProcessInfo {
                    name,
                    path,
                    uid: Some(info.pbi_uid),
                });
            }
        }
        None
    }

    fn resolve_managed_pid((pid, socket, uid): (i32, u64, u32)) -> Option<ManagedProcess> {
        let path = resolve_pid_path(pid)?;
        let name = std::path::Path::new(&path)
            .file_name()?
            .to_str()?
            .to_owned();
        Some(ManagedProcess {
            pid: pid as u32,
            socket: Some(socket),
            process: ProcessInfo {
                name,
                path,
                uid: Some(uid),
            },
        })
    }

    pub fn find_managed_process(
        network: Network,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<ManagedProcess> {
        owner_with_image(|| live_socket(network, local, remote), resolve_managed_pid)
    }

    pub fn find_managed_loopback_tcp_process(
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<ManagedProcess> {
        // SAFETY: `geteuid()` is always safe to call and has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if euid == 0 {
            return find_managed_process(Network::Tcp, local, remote);
        }
        owner_with_image(
            || {
                live_socket_filtered(Network::Tcp, local, remote, |pid| {
                    bsd_info_same_uid_checked(pid, euid)
                })
            },
            resolve_managed_pid,
        )
    }

    fn live_socket(
        network: Network,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<(i32, u64, u32)> {
        live_socket_filtered(network, local, remote, bsd_info_checked)
    }

    fn live_socket_filtered(
        network: Network,
        local: SocketAddr,
        remote: SocketAddr,
        mut inspect_bsd: impl FnMut(i32) -> Result<Option<BSDInfo>, ()>,
    ) -> Option<(i32, u64, u32)> {
        let mut matches = Vec::new();
        for pid in pids_by_type(ProcFilter::All).ok()? {
            if pid == 0 {
                continue;
            }
            let pid = pid as i32;
            let Some(info) = inspect_bsd(pid).ok()? else {
                continue;
            };
            let Some(fds) = pid_fds_checked(pid, info.pbi_nfiles as usize).ok()? else {
                continue;
            };
            for fd in fds
                .iter()
                .filter(|fd| fd.proc_fdtype == ProcFDType::Socket as u32)
            {
                let socket = match socket_fd_info_checked(pid, fd.proc_fd).ok()? {
                    SocketFdProbe::Socket(socket) => socket,
                    SocketFdProbe::FdGone => continue,
                    SocketFdProbe::ProcessGone => break,
                };
                // SAFETY: `soi_kind` selects the active union field of `soi_proto`.
                let ini = unsafe {
                    match (network, SocketInfoKind::from(socket.psi.soi_kind)) {
                        (Network::Tcp, SocketInfoKind::Tcp) => {
                            &socket.psi.soi_proto.pri_tcp.tcpsi_ini
                        }
                        (Network::Udp, SocketInfoKind::In) => &socket.psi.soi_proto.pri_in,
                        _ => continue,
                    }
                };
                if !sock_matches(local, ini.insi_lport, ini) {
                    continue;
                }
                let is_v6 = ini.insi_vflag & 0x2 != 0;
                // SAFETY: `insi_vflag & 0x2` selects whether `ina_6` or `ina_46` is active.
                let (local_ip, remote_ip) = unsafe {
                    if is_v6 {
                        (
                            IpAddr::from(ini.insi_laddr.ina_6.s6_addr),
                            IpAddr::from(ini.insi_faddr.ina_6.s6_addr),
                        )
                    } else {
                        (
                            IpAddr::from(Ipv4Addr::from(u32::from_be(
                                ini.insi_laddr.ina_46.i46a_addr4.s_addr,
                            ))),
                            IpAddr::from(Ipv4Addr::from(u32::from_be(
                                ini.insi_faddr.ina_46.i46a_addr4.s_addr,
                            ))),
                        )
                    }
                };
                let peer = SocketAddr::new(
                    remote_ip.to_canonical(),
                    (ini.insi_fport as u16).swap_bytes(),
                );
                if peer == remote
                    || (network == Network::Udp && peer.ip().is_unspecified() && peer.port() == 0)
                {
                    matches.push((
                        (pid, socket.psi.soi_so, info.pbi_uid),
                        local_ip.to_canonical() == local.ip(),
                    ));
                }
            }
        }
        unique_owner(matches).filter(|(_, cookie, _)| *cookie != 0)
    }

    /// Outcome of probing a single socket fd with `PROC_PIDFDSOCKETINFO`.
    #[allow(
        clippy::large_enum_variant,
        reason = "SocketFDInfo stays unboxed on the per-fd scan path; the enum lives briefly on the stack"
    )]
    pub(crate) enum SocketFdProbe {
        Socket(SocketFDInfo),
        FdGone,
        ProcessGone,
    }

    /// Fetch `BSDInfo` for `pid`, preserving `errno` across `proc_pidinfo`.
    ///
    /// Returns `Ok(None)` when the process has exited (`ESRCH`) or is an
    /// unreaped zombie (`DARWIN_SZOMB`), and `Err(())` on any other error
    /// (such as `EPERM`/`EACCES`) so callers fail closed.
    pub(crate) fn bsd_info_checked(pid: i32) -> Result<Option<BSDInfo>, ()> {
        bsd_info_raw(pid).map_err(|_| ())
    }

    /// Fetch `BSDInfo` for unprivileged same-UID loopback inspection.
    ///
    /// Skips exited/zombie PIDs, `EPERM`/`EACCES` unreadable foreign PIDs, and
    /// PIDs owned by another UID (`Ok(None)`), while failing closed (`Err(())`)
    /// on any other unexpected OS error.
    pub(crate) fn bsd_info_same_uid_checked(pid: i32, euid: u32) -> Result<Option<BSDInfo>, ()> {
        match bsd_info_raw(pid) {
            Ok(Some(info)) if info.pbi_uid == euid => Ok(Some(info)),
            Ok(_) | Err(Some(libc::EPERM | libc::EACCES)) => Ok(None),
            Err(_) => Err(()),
        }
    }

    fn bsd_info_raw(pid: i32) -> Result<Option<BSDInfo>, Option<i32>> {
        // SAFETY: `BSDInfo` is a `#[repr(C)]` plain-old-data struct of integers
        // and `c_char` arrays, so an all-zero value is valid prior to `proc_pidinfo`.
        let mut info: BSDInfo = unsafe { std::mem::zeroed() };
        let size = libc::c_int::try_from(std::mem::size_of::<BSDInfo>()).map_err(|_| None)?;
        // SAFETY: `__error()` returns a valid thread-local `errno` pointer on Darwin.
        unsafe {
            *libc::__error() = 0;
        }
        // SAFETY: `info` points to `size` writable bytes matching `PROC_PIDTBSDINFO`.
        let ret = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut BSDInfo).cast::<libc::c_void>(),
                size,
            )
        };
        if ret > 0 {
            if info.pbi_status == DARWIN_SZOMB {
                Ok(None)
            } else {
                Ok(Some(info))
            }
        } else {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::ESRCH) => Ok(None),
                err => Err(err),
            }
        }
    }

    /// Fetch `pid`'s fd table while distinguishing `0` open fds (`ret == 0`
    /// with `errno == 0`), exited processes (`ESRCH`), and fatal lookup
    /// failures (`EPERM` or table still full at [`PID_FD_CAP`]).
    pub(crate) fn pid_fds_checked(
        pid: i32,
        reported_count: usize,
    ) -> Result<Option<Vec<ProcFDInfo>>, ()> {
        let mut cap = reported_count.clamp(16, PID_FD_CAP);
        loop {
            let mut buf: Vec<ProcFDInfo> = Vec::with_capacity(cap);
            let buf_bytes =
                libc::c_int::try_from(cap * std::mem::size_of::<ProcFDInfo>()).map_err(|_| ())?;
            // SAFETY: `__error()` returns a valid thread-local `errno` pointer on Darwin.
            unsafe {
                *libc::__error() = 0;
            }
            // SAFETY: `buf.spare_capacity_mut()` has at least `cap` writable
            // `ProcFDInfo`-sized slots (`buf.capacity() >= cap`), matching `buf_bytes`.
            let ret = unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDLISTFDS,
                    0,
                    buf.spare_capacity_mut().as_mut_ptr().cast::<libc::c_void>(),
                    buf_bytes,
                )
            };
            if ret == 0 {
                return match std::io::Error::last_os_error().raw_os_error() {
                    Some(0) | None => Ok(Some(Vec::new())),
                    Some(libc::ESRCH) => Ok(None),
                    _ => Err(()),
                };
            }
            if ret < 0 {
                return if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    Ok(None)
                } else {
                    Err(())
                };
            }
            let actual_len = ((ret as usize) / std::mem::size_of::<ProcFDInfo>()).min(cap);
            // SAFETY: `proc_pidinfo` returned `ret > 0` initialized bytes into `buf`'s
            // spare capacity, so the first `actual_len <= cap <= buf.capacity()` slots are valid.
            unsafe {
                buf.set_len(actual_len);
            }
            if actual_len < cap {
                return Ok(Some(buf));
            }
            if cap < PID_FD_CAP {
                cap = (cap * 2).min(PID_FD_CAP);
            } else {
                return Err(());
            }
        }
    }

    /// Probe socket details for `(pid, fd)`, preserving `errno`.
    ///
    /// Returns [`SocketFdProbe::FdGone`] when the descriptor closed or was
    /// replaced with a non-socket after `PROC_PIDLISTFDS`,
    /// [`SocketFdProbe::ProcessGone`] on `ESRCH`, and `Err(())` on any other
    /// error (`EPERM`/`EACCES`, etc.).
    pub(crate) fn socket_fd_info_checked(pid: i32, fd: i32) -> Result<SocketFdProbe, ()> {
        let mut sfd = SocketFDInfo::default();
        let size = libc::c_int::try_from(std::mem::size_of::<SocketFDInfo>()).map_err(|_| ())?;
        // SAFETY: `__error()` returns a valid thread-local `errno` pointer on Darwin.
        unsafe {
            *libc::__error() = 0;
        }
        // SAFETY: `sfd` points to `size` writable bytes matching `PROC_PIDFDSOCKETINFO`.
        let ret = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd,
                PIDFDInfoFlavor::SocketInfo as libc::c_int,
                (&mut sfd as *mut SocketFDInfo).cast::<libc::c_void>(),
                size,
            )
        };
        if ret > 0 {
            return Ok(SocketFdProbe::Socket(sfd));
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => Ok(SocketFdProbe::ProcessGone),
            Some(libc::EBADF | libc::ENOENT | libc::ENOTSOCK | libc::EINVAL) => {
                Ok(SocketFdProbe::FdGone)
            }
            _ => Err(()),
        }
    }

    /// Upper bound on the fd-list buffer in [`pid_fds`] — 64 Ki entries is
    /// past any sane `RLIMIT_NOFILE`, and the buffer is a transient probe
    /// allocation (`ProcFDInfo` is 8 B; a doubling can overshoot the cap
    /// once, so ≤ ~1 MiB transient, reached only for a process that
    /// actually nears the bound).
    const PID_FD_CAP: usize = 1 << 16;

    /// Upper bound for `KERN_PROCARGS2` sysctl reads (4 MiB).
    const MAX_PROCARGS2_BYTES: usize = 4 * 1024 * 1024;

    /// Resolve an executable path via `proc_pidpath`, falling back to
    /// `KERN_PROCARGS2` when the binary on disk has been unlinked/replaced.
    pub(crate) fn resolve_pid_path(pid: i32) -> Option<String> {
        if let Ok(path) = pidpath(pid) {
            if !path.is_empty() {
                return Some(path);
            }
        }
        procargs2_exec_path(pid)
    }

    /// Extract the NUL-terminated `exec_path` from a `KERN_PROCARGS2` buffer,
    /// which starts with a native-endian `c_int` (`argc`).
    pub(crate) fn parse_procargs2_exec_path(buf: &[u8]) -> Option<String> {
        let header_len = std::mem::size_of::<libc::c_int>();
        if buf.len() <= header_len {
            return None;
        }
        let tail = &buf[header_len..];
        let end = tail.iter().position(|&b| b == 0)?;
        if end == 0 {
            return None;
        }
        std::str::from_utf8(&tail[..end]).ok().map(str::to_owned)
    }

    pub(crate) fn procargs2_exec_path(pid: i32) -> Option<String> {
        let mut mib: [libc::c_int; 3] = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let mut size: libc::size_t = 0;
        // SAFETY: `mib` contains 3 valid `CTL_KERN`/`KERN_PROCARGS2`/`pid` elements;
        // a null `oldp` probes the required buffer byte length into `size`.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || size <= std::mem::size_of::<libc::c_int>() || size > MAX_PROCARGS2_BYTES {
            return None;
        }

        for _ in 0..2 {
            let mut buf = vec![0u8; size];
            let mut actual = size;
            // SAFETY: `mib` contains 3 valid elements and `buf` has `actual` writable bytes.
            let rc = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as libc::c_uint,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    &mut actual,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc == 0 {
                let len = actual.min(buf.len());
                return parse_procargs2_exec_path(&buf[..len]);
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
                return None;
            }
            size = size.saturating_mul(2).min(MAX_PROCARGS2_BYTES);
            if size <= buf.len() {
                return None;
            }
        }
        None
    }

    /// Fetch a pid's fd table. `pbi_nfiles` is only a snapshot: a process
    /// that opened fds between the `PROC_PIDTBSDINFO` read and this call
    /// has more entries than it reports, and `PROC_PIDLISTFDS` silently
    /// truncates to the buffer size — the newest (highest-numbered) fds
    /// fall off first. A buffer that comes back exactly full may be
    /// hiding a tail, so retry with double capacity until the kernel
    /// reports headroom (or the bound is hit). This is what the
    /// dependent-crate test flake was: a parallel test opening sockets
    /// could push our own test process past the snapshot count, dropping
    /// the just-bound listener from the scan.
    pub(crate) fn pid_fds(
        pid: i32,
        reported_count: usize,
    ) -> Option<Vec<libproc::libproc::file_info::ProcFDInfo>> {
        let mut cap = reported_count.clamp(16, PID_FD_CAP);
        loop {
            match listpidinfo::<ListFDs>(pid, cap) {
                // Fewer entries than capacity: complete enumeration.
                Ok(fds) if fds.len() < cap => return Some(fds),
                // Exactly full: either the process holds precisely `cap`
                // fds (one wasted retry proves it) or the tail was cut.
                Ok(_) if cap < PID_FD_CAP => cap *= 2,
                Ok(fds) => return Some(fds),
                Err(_) => return None,
            }
        }
    }

    fn matches_socket(
        network: Network,
        local: SocketAddr,
        kind: SocketInfoKind,
        sinfo: &libproc::libproc::net_info::SocketInfoProto,
    ) -> bool {
        unsafe {
            match (network, kind) {
                (Network::Tcp, SocketInfoKind::Tcp) => {
                    let tcp = &sinfo.pri_tcp;
                    sock_matches(local, tcp.tcpsi_ini.insi_lport, &tcp.tcpsi_ini)
                }
                (Network::Udp, SocketInfoKind::In) => {
                    let ini = &sinfo.pri_in;
                    sock_matches(local, ini.insi_lport, ini)
                }
                _ => false,
            }
        }
    }

    fn sock_matches(
        target: SocketAddr,
        lport_net: i32,
        ini: &libproc::libproc::net_info::InSockInfo,
    ) -> bool {
        // `insi_lport` stores the port in network byte order in the low 16 bits.
        let port = (lport_net as u16).swap_bytes();
        if port != target.port() {
            return false;
        }
        // insi_vflag: 0x1 = IPv4, 0x2 = IPv6.
        let is_v6 = ini.insi_vflag & 0x2 != 0;
        let found_ip = unsafe {
            if is_v6 {
                IpAddr::V6(Ipv6Addr::from(ini.insi_laddr.ina_6.s6_addr))
            } else {
                let raw = ini.insi_laddr.ina_46.i46a_addr4.s_addr;
                IpAddr::V4(Ipv4Addr::from(u32::from_be(raw)))
            }
        };
        addr_matches(found_ip, target.ip())
    }

    fn addr_matches(found: IpAddr, target: IpAddr) -> bool {
        if found == target {
            return true;
        }
        match (found, target) {
            (IpAddr::V4(f), _) if f.is_unspecified() => true,
            (IpAddr::V6(f), _) if f.is_unspecified() => true,
            (IpAddr::V6(f), IpAddr::V4(t)) => f.to_ipv4_mapped() == Some(t),
            _ => false,
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod platform {
    use super::{ManagedProcess, Network, ProcessInfo, SocketAddr};

    pub fn find_managed_process(
        _: Network,
        _: SocketAddr,
        _: SocketAddr,
    ) -> Option<ManagedProcess> {
        None
    }

    pub fn find_managed_loopback_tcp_process(
        _: SocketAddr,
        _: SocketAddr,
    ) -> Option<ManagedProcess> {
        None
    }

    pub fn find_process(_network: Network, _local: SocketAddr) -> Option<ProcessInfo> {
        // Process lookup is not yet implemented for this platform. PROCESS-NAME,
        // PROCESS-PATH and UID rules will silently fail to match until it is.
        None
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::{
        canonical_endpoint, owner_with_image, unique_owner, ManagedProcess, Network, ProcessInfo,
        SocketAddr,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use tracing::trace;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_SYN_SENT, MIB_UDP6ROW_OWNER_PID,
        MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const MAX_RETRIES: u32 = 3;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    pub fn find_process(network: Network, local: SocketAddr) -> Option<ProcessInfo> {
        let pid = socket_owner(network, local)?;
        identify_process(pid, process_path(pid), || socket_owner(network, local))
    }

    pub fn find_managed_process(
        network: Network,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<ManagedProcess> {
        owner_with_image(
            || managed_owner(network, local, remote),
            |pid| {
                // Keep the process object open until the endpoint is rechecked.
                let process = ProcessHandle::open(pid).ok()?;
                let path = process.image_path(String::from_utf16).ok()?.ok()?;
                let identity = managed_image(pid, path)?;
                Some((identity, process))
            },
        )
        .map(|(identity, _process)| identity)
    }

    pub fn find_managed_loopback_tcp_process(
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<ManagedProcess> {
        find_managed_process(Network::Tcp, local, remote)
    }

    fn managed_image(pid: u32, path: String) -> Option<ManagedProcess> {
        let name = std::path::Path::new(&path)
            .file_name()?
            .to_str()?
            .to_owned();
        Some(ManagedProcess {
            pid,
            socket: None,
            process: ProcessInfo {
                name,
                path,
                uid: None,
            },
        })
    }

    fn managed_owner(network: Network, local: SocketAddr, remote: SocketAddr) -> Option<u32> {
        let v6 = read_table(network, AF_INET6)?;
        let mut candidates = Vec::new();
        if local.is_ipv4() {
            let v4 = read_table(network, AF_INET)?;
            match network {
                Network::Tcp => append_managed_rows::<MIB_TCPROW_OWNER_PID>(
                    &v4,
                    local,
                    remote,
                    &mut candidates,
                )?,
                Network::Udp => append_managed_rows::<MIB_UDPROW_OWNER_PID>(
                    &v4,
                    local,
                    remote,
                    &mut candidates,
                )?,
            }
        }
        match network {
            Network::Tcp => {
                append_managed_rows::<MIB_TCP6ROW_OWNER_PID>(&v6, local, remote, &mut candidates)?;
            }
            Network::Udp => {
                append_managed_rows::<MIB_UDP6ROW_OWNER_PID>(&v6, local, remote, &mut candidates)?;
            }
        }
        unique_owner(candidates).filter(|pid| *pid != 0)
    }

    fn append_managed_rows<R: RowAccess>(
        buf: &[u8],
        local: SocketAddr,
        remote: SocketAddr,
        out: &mut Vec<(u32, bool)>,
    ) -> Option<()> {
        let count = u32::from_ne_bytes(buf.get(..4)?.try_into().ok()?) as usize;
        let size = std::mem::size_of::<R>();
        let bytes = buf.get(4..)?.get(..count.checked_mul(size)?)?;
        for row in bytes.chunks_exact(size) {
            // SAFETY: the table layout is documented and size checked.
            let row = unsafe { std::ptr::read_unaligned(row.as_ptr().cast::<R>()) };
            let ip = row.local_addr().to_canonical();
            if row.is_current()
                && row.local_port() == local.port()
                && addr_matches(ip, local.ip())
                && row
                    .remote_endpoint()
                    .is_none_or(|peer| canonical_endpoint(peer) == remote)
            {
                out.push((row.owning_pid(), ip == local.ip()));
            }
        }
        Some(())
    }

    fn socket_owner(network: Network, local: SocketAddr) -> Option<u32> {
        // A dual-mode AF_INET6 socket on an IPv4 address is listed in the
        // IPv6 table, under the IPv4-mapped address.
        match (network, local.is_ipv4()) {
            (Network::Tcp, true) => walk_tcp_table::<MIB_TCPROW_OWNER_PID>(AF_INET, local)
                .or_else(|| walk_tcp_table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6, local)),
            (Network::Tcp, false) => walk_tcp_table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6, local),
            (Network::Udp, true) => walk_udp_table::<MIB_UDPROW_OWNER_PID>(AF_INET, local)
                .or_else(|| walk_udp_table::<MIB_UDP6ROW_OWNER_PID>(AF_INET6, local)),
            (Network::Udp, false) => walk_udp_table::<MIB_UDP6ROW_OWNER_PID>(AF_INET6, local),
        }
    }

    fn identify_process(
        pid: u32,
        image_path: Result<String, u32>,
        recheck_owner: impl FnOnce() -> Option<u32>,
    ) -> Option<ProcessInfo> {
        let (name, path) = match image_path {
            Ok(path) => {
                let name = std::path::Path::new(&path)
                    .file_name()?
                    .to_string_lossy()
                    .into_owned();
                (name, path)
            }
            Err(ERROR_ACCESS_DENIED) => {
                let name = process_basename(pid)?;
                // The socket can close or change owners while the process list is read.
                if recheck_owner() != Some(pid) {
                    return None;
                }
                (name, String::new())
            }
            Err(_) => return None,
        };
        trace!(pid, name, path, "process_lookup: matched via Win32 API");
        Some(ProcessInfo {
            name,
            path,
            uid: None,
        })
    }

    // ── Unified table walk ──────────────────────────────────────────────

    fn walk_tcp_table<R: RowAccess>(family: u32, target: SocketAddr) -> Option<u32> {
        parse_table::<R>(&read_table(Network::Tcp, family)?, target)
    }

    fn walk_udp_table<R: RowAccess>(family: u32, target: SocketAddr) -> Option<u32> {
        parse_table::<R>(&read_table(Network::Udp, family)?, target)
    }

    fn read_table(network: Network, family: u32) -> Option<Vec<u8>> {
        let query = |buffer, size| unsafe {
            match network {
                Network::Tcp => {
                    GetExtendedTcpTable(buffer, size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
                }
                Network::Udp => {
                    GetExtendedUdpTable(buffer, size, 0, family, UDP_TABLE_OWNER_PID, 0)
                }
            }
        };
        for _ in 0..MAX_RETRIES {
            let mut size = 0;
            query(std::ptr::null_mut(), &mut size);
            let mut buf = vec![0u8; size as usize];
            match query(buf.as_mut_ptr().cast(), &mut size) {
                0 => return Some(buf),
                ERROR_INSUFFICIENT_BUFFER => {}
                _ => return None,
            }
        }
        None
    }

    // ── Row access trait (unified for TCP and UDP) ───────────────────────

    trait RowAccess {
        fn local_addr(&self) -> IpAddr;
        fn local_port(&self) -> u16;
        fn owning_pid(&self) -> u32;
        fn remote_endpoint(&self) -> Option<SocketAddr> {
            None
        }
        fn is_current(&self) -> bool {
            true
        }
    }

    fn active_tcp_state(state: u32) -> bool {
        (MIB_TCP_STATE_SYN_SENT as u32..=MIB_TCP_STATE_LAST_ACK as u32).contains(&state)
    }

    impl RowAccess for MIB_TCPROW_OWNER_PID {
        fn is_current(&self) -> bool {
            active_tcp_state(self.dwState)
        }
        fn local_addr(&self) -> IpAddr {
            IpAddr::V4(Ipv4Addr::from(u32::from_be(self.dwLocalAddr)))
        }
        fn local_port(&self) -> u16 {
            u16::from_be(self.dwLocalPort as u16)
        }
        fn remote_endpoint(&self) -> Option<SocketAddr> {
            Some(SocketAddr::new(
                IpAddr::from(Ipv4Addr::from(u32::from_be(self.dwRemoteAddr))),
                u16::from_be(self.dwRemotePort as u16),
            ))
        }
        fn owning_pid(&self) -> u32 {
            self.dwOwningPid
        }
    }

    impl RowAccess for MIB_TCP6ROW_OWNER_PID {
        fn is_current(&self) -> bool {
            active_tcp_state(self.dwState)
        }
        fn local_addr(&self) -> IpAddr {
            IpAddr::V6(Ipv6Addr::from(self.ucLocalAddr))
        }
        fn local_port(&self) -> u16 {
            u16::from_be(self.dwLocalPort as u16)
        }
        fn remote_endpoint(&self) -> Option<SocketAddr> {
            Some(SocketAddr::new(
                IpAddr::from(self.ucRemoteAddr),
                u16::from_be(self.dwRemotePort as u16),
            ))
        }
        fn owning_pid(&self) -> u32 {
            self.dwOwningPid
        }
    }

    impl RowAccess for MIB_UDPROW_OWNER_PID {
        fn local_addr(&self) -> IpAddr {
            IpAddr::V4(Ipv4Addr::from(u32::from_be(self.dwLocalAddr)))
        }
        fn local_port(&self) -> u16 {
            u16::from_be(self.dwLocalPort as u16)
        }
        fn owning_pid(&self) -> u32 {
            self.dwOwningPid
        }
    }

    impl RowAccess for MIB_UDP6ROW_OWNER_PID {
        fn local_addr(&self) -> IpAddr {
            IpAddr::V6(Ipv6Addr::from(self.ucLocalAddr))
        }
        fn local_port(&self) -> u16 {
            u16::from_be(self.dwLocalPort as u16)
        }
        fn owning_pid(&self) -> u32 {
            self.dwOwningPid
        }
    }

    fn parse_table<R: RowAccess>(buf: &[u8], target: SocketAddr) -> Option<u32> {
        if buf.len() < 4 {
            return None;
        }
        let num_entries = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let row_size = std::mem::size_of::<R>();
        for i in 0..num_entries as usize {
            let offset = 4 + i * row_size;
            if offset + row_size > buf.len() {
                break;
            }
            // SAFETY: read_unaligned handles misalignment from Vec<u8>.
            let row = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const R) };
            if row.local_port() != target.port() {
                continue;
            }
            let addr = row.local_addr();
            if addr_matches(addr, target.ip()) {
                return Some(row.owning_pid());
            }
        }
        None
    }

    // ── Address matching ────────────────────────────────────────────────

    /// Match a row address against the target: exact match, wildcard
    /// (unspecified 0.0.0.0 / ::), or v4-mapped-v6.
    fn addr_matches(found: IpAddr, target: IpAddr) -> bool {
        if found == target {
            return true;
        }
        match (found, target) {
            (IpAddr::V4(f), _) if f.is_unspecified() => true,
            (IpAddr::V6(f), _) if f.is_unspecified() => true,
            (IpAddr::V6(f), IpAddr::V4(t)) => f.to_ipv4_mapped() == Some(t),
            _ => false,
        }
    }

    // ── Process path lookup ─────────────────────────────────────────────

    /// Use `QueryFullProcessImageNameW` with `PROCESS_QUERY_LIMITED_INFORMATION`.
    /// Per MSDN, this API is *documented* to work with a limited handle
    /// (unlike `GetModuleFileNameExW` which requires `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`).
    fn process_path(pid: u32) -> Result<String, u32> {
        ProcessHandle::open(pid)?.image_path(String::from_utf16_lossy)
    }

    struct ProcessHandle(windows_sys::Win32::Foundation::HANDLE);

    impl ProcessHandle {
        fn open(pid: u32) -> Result<Self, u32> {
            unsafe {
                let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if handle.is_null() {
                    return Err(GetLastError());
                }
                Ok(Self(handle))
            }
        }

        fn image_path<T>(&self, decode: impl FnOnce(&[u16]) -> T) -> Result<T, u32> {
            let mut buf = [0u16; 1024];
            let mut size = buf.len() as u32;
            let ok = unsafe {
                QueryFullProcessImageNameW(self.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut size)
            };
            if ok == 0 {
                Err(unsafe { GetLastError() })
            } else {
                Ok(decode(&buf[..size as usize]))
            }
        }
    }

    impl Drop for ProcessHandle {
        fn drop(&mut self) {
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    fn process_basename(pid: u32) -> Option<String> {
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut has_entry = Process32FirstW(snapshot, &mut entry);
            let name = loop {
                if has_entry == 0 {
                    break None;
                }
                if entry.th32ProcessID == pid {
                    let end = entry
                        .szExeFile
                        .iter()
                        .position(|unit| *unit == 0)
                        .unwrap_or(entry.szExeFile.len());
                    break (end != 0).then(|| String::from_utf16_lossy(&entry.szExeFile[..end]));
                }
                has_entry = Process32NextW(snapshot, &mut entry);
            };
            let _ = CloseHandle(snapshot);
            name
        }
    }

    #[cfg(test)]
    #[test]
    fn managed_lookup_rechecks_owner_after_reading_image() {
        let mut observations = [41, 42].into_iter();
        let path = String::from(r"C:\selected.exe");
        assert!(owner_with_image(|| observations.next(), |pid| managed_image(pid, path)).is_none());
    }

    #[cfg(test)]
    #[test]
    fn managed_windows_udp_rejects_distinct_owners_with_the_same_local_endpoint() {
        let local = "127.0.0.1:41000".parse().unwrap();
        let remote = "203.0.113.9:53".parse().unwrap();
        let mut rows = 2u32.to_ne_bytes().to_vec();
        for (address, pid) in [(Ipv4Addr::LOCALHOST, 21u32), (Ipv4Addr::UNSPECIFIED, 22u32)] {
            rows.extend_from_slice(&u32::from(address).to_be().to_ne_bytes());
            rows.extend_from_slice(&u32::from(41000u16.to_be()).to_ne_bytes());
            rows.extend_from_slice(&pid.to_ne_bytes());
        }
        let mut candidates = Vec::new();
        append_managed_rows::<MIB_UDPROW_OWNER_PID>(&rows, local, remote, &mut candidates).unwrap();
        assert_eq!(parse_table::<MIB_UDPROW_OWNER_PID>(&rows, local), Some(21));
        assert_eq!(unique_owner(candidates), None);
    }

    #[cfg(test)]
    #[test]
    fn managed_windows_udp_rejects_unique_wildcard_bind_for_v4_and_v6() {
        let remote = "203.0.113.9:53".parse().unwrap();
        let local_v4 = "127.0.0.1:41001".parse().unwrap();
        let local_v6 = "[::1]:41001".parse().unwrap();

        let encode_v4 = |entries: &[(Ipv4Addr, u32)]| -> Vec<u8> {
            let mut buf = (entries.len() as u32).to_ne_bytes().to_vec();
            for &(address, pid) in entries {
                buf.extend_from_slice(&u32::from(address).to_be().to_ne_bytes());
                buf.extend_from_slice(&u32::from(41001u16.to_be()).to_ne_bytes());
                buf.extend_from_slice(&pid.to_ne_bytes());
            }
            buf
        };
        let encode_v6 = |entries: &[(Ipv6Addr, u32)]| -> Vec<u8> {
            let mut buf = (entries.len() as u32).to_ne_bytes().to_vec();
            for &(address, pid) in entries {
                buf.extend_from_slice(&address.octets());
                buf.extend_from_slice(&0u32.to_ne_bytes());
                buf.extend_from_slice(&u32::from(41001u16.to_be()).to_ne_bytes());
                buf.extend_from_slice(&pid.to_ne_bytes());
            }
            buf
        };

        // Single IPv4 wildcard bind must be rejected even when unique.
        let v4_wild = encode_v4(&[(Ipv4Addr::UNSPECIFIED, 21)]);
        let mut candidates = Vec::new();
        append_managed_rows::<MIB_UDPROW_OWNER_PID>(&v4_wild, local_v4, remote, &mut candidates)
            .unwrap();
        assert_eq!(candidates, vec![(21, false)]);
        assert_eq!(unique_owner(candidates), None);

        // Single IPv6 wildcard bind (`::`) matches both v4 and v6 queries in
        // ordinary lookup, but managed lookup must reject both when wildcard-only.
        let v6_wild = encode_v6(&[(Ipv6Addr::UNSPECIFIED, 22)]);
        for target in [local_v4, local_v6] {
            let mut candidates = Vec::new();
            append_managed_rows::<MIB_UDP6ROW_OWNER_PID>(&v6_wild, target, remote, &mut candidates)
                .unwrap();
            assert_eq!(candidates, vec![(22, false)]);
            assert_eq!(unique_owner(candidates), None);
        }

        // Cross-table competition: exact v4 pid 21 + v6 wildcard pid 22 -> None.
        let v4_exact = encode_v4(&[(Ipv4Addr::LOCALHOST, 21)]);
        let mut candidates = Vec::new();
        append_managed_rows::<MIB_UDPROW_OWNER_PID>(&v4_exact, local_v4, remote, &mut candidates)
            .unwrap();
        append_managed_rows::<MIB_UDP6ROW_OWNER_PID>(&v6_wild, local_v4, remote, &mut candidates)
            .unwrap();
        assert_eq!(unique_owner(candidates), None);

        // Same owner holding both exact and wildcard rows on the endpoint is unambiguous.
        let v4_same_owner = encode_v4(&[(Ipv4Addr::LOCALHOST, 21), (Ipv4Addr::UNSPECIFIED, 21)]);
        let mut candidates = Vec::new();
        append_managed_rows::<MIB_UDPROW_OWNER_PID>(
            &v4_same_owner,
            local_v4,
            remote,
            &mut candidates,
        )
        .unwrap();
        assert_eq!(unique_owner(candidates), Some(21));
    }

    #[cfg(test)]
    #[test]
    fn denied_image_path_uses_live_basename_only_for_the_same_owner() {
        let pid = std::process::id();
        let executable = std::env::current_exe().unwrap();
        let info = identify_process(pid, Err(ERROR_ACCESS_DENIED), || Some(pid)).unwrap();
        assert_eq!(info.name, executable.file_name().unwrap().to_string_lossy());
        assert!(info.path.is_empty());
        assert!(identify_process(pid, Err(ERROR_ACCESS_DENIED), || None).is_none());
        assert!(identify_process(pid, Err(ERROR_ACCESS_DENIED), || Some(0)).is_none());
    }
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
mod tests {
    use super::*;

    #[test]
    fn managed_lookup_rejects_incomplete_ownership_scan() {
        let selected = Ok(Some((41, true)));
        let exited_or_unrelated = Ok(None);
        let inaccessible = Err(());
        assert_eq!(
            unique_inspected_owner([selected, exited_or_unrelated]),
            Some(41)
        );
        assert_eq!(unique_inspected_owner([selected, inaccessible]), None);
        assert_eq!(unique_inspected_owner([inaccessible, selected]), None);
    }

    #[test]
    fn managed_unique_owner_rejects_wildcard_only_and_allows_same_owner_with_exact() {
        assert_eq!(unique_owner([(41, false)]), None);
        assert_eq!(unique_owner([(41, false), (41, true)]), Some(41));
        assert_eq!(unique_owner([(41, true), (42, false)]), None);
        assert_eq!(unique_owner([(42, false), (41, true)]), None);
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn managed_udp_lookup_rejects_live_wildcard_bind_and_accepts_exact_bind() {
        let remote = "203.0.113.9:53".parse().unwrap();

        let wildcard = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let wildcard_local = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            wildcard.local_addr().unwrap().port(),
        );
        assert!(find_process(Network::Udp, wildcard_local).is_some());
        assert!(find_managed_process(Network::Udp, wildcard_local, remote)
            .await
            .is_none());

        let exact = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let exact_local = exact.local_addr().unwrap();
        let found = find_managed_process(Network::Udp, exact_local, remote)
            .await
            .unwrap();
        assert_eq!(found.pid, std::process::id());
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn managed_tcp_lookup_requires_original_remote_endpoint() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(remote).await.unwrap();
        let (_stream, _) = listener.accept().await.unwrap();
        let local = client.local_addr().unwrap();
        let found = find_managed_process(Network::Tcp, local, remote)
            .await
            .unwrap();
        assert_eq!(found.pid, std::process::id());
        let different_remote = "127.0.0.2:7".parse().unwrap();
        assert!(find_managed_process(Network::Tcp, local, different_remote)
            .await
            .is_none());
    }

    #[tokio::test]
    async fn managed_loopback_tcp_lookup_validates_bounds_and_finds_self() {
        // Non-loopback or zero-port endpoints always fail closed at entry.
        assert!(find_managed_loopback_tcp_process(
            "192.0.2.10:40000".parse().unwrap(),
            "127.0.0.1:7890".parse().unwrap(),
        )
        .await
        .is_none());
        assert!(find_managed_loopback_tcp_process(
            "[::ffff:192.0.2.10]:40000".parse().unwrap(),
            "127.0.0.1:7890".parse().unwrap(),
        )
        .await
        .is_none());
        assert!(find_managed_loopback_tcp_process(
            "127.0.0.1:40000".parse().unwrap(),
            "192.0.2.1:7890".parse().unwrap(),
        )
        .await
        .is_none());
        assert!(find_managed_loopback_tcp_process(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:7890".parse().unwrap(),
        )
        .await
        .is_none());
        assert!(find_managed_loopback_tcp_process(
            "127.0.0.1:40000".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .await
        .is_none());

        // IPv4 loopback pair.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(remote).await.unwrap();
        let (_accepted, _) = listener.accept().await.unwrap();
        let local = client.local_addr().unwrap();
        let found = find_managed_loopback_tcp_process(local, remote)
            .await
            .expect("127.0.0.1 loopback TCP 4-tuple must locate current test process");
        assert_eq!(found.pid, std::process::id());
        assert!(!found.process.path.is_empty());

        let different_remote = "127.0.0.2:7".parse().unwrap();
        assert!(find_managed_loopback_tcp_process(local, different_remote)
            .await
            .is_none());

        // Dual-stack v4-mapped IPv6 addresses (`::ffff:127.0.0.1`) canonicalize cleanly.
        let mapped_local = SocketAddr::new(
            std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
            local.port(),
        );
        let mapped_remote = SocketAddr::new(
            std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
            remote.port(),
        );
        let found_mapped = find_managed_loopback_tcp_process(mapped_local, mapped_remote)
            .await
            .expect("::ffff:127.0.0.1 canonicalization must resolve current test process");
        assert_eq!(found_mapped.pid, std::process::id());

        // Native IPv6 loopback (`[::1]`).
        if let Ok(listener6) = tokio::net::TcpListener::bind("[::1]:0").await {
            let remote6 = listener6.local_addr().unwrap();
            let client6 = tokio::net::TcpStream::connect(remote6).await.unwrap();
            let (_accepted6, _) = listener6.accept().await.unwrap();
            let local6 = client6.local_addr().unwrap();
            let found6 = find_managed_loopback_tcp_process(local6, remote6)
                .await
                .expect("[::1] loopback TCP 4-tuple must locate current test process");
            assert_eq!(found6.pid, std::process::id());
        }
    }

    /// Regression for the dependent-crate full-run flake (seen on macOS in
    /// `meow-tunnel`'s process-enrichment tests): `pbi_nfiles` is a
    /// snapshot, `PROC_PIDLISTFDS` truncates to the buffer — under parallel
    /// fd churn the just-bound socket's entry fell off the tail and the
    /// lookup missed it. `pid_fds` must grow past a stale count.
    #[cfg(target_os = "macos")]
    #[test]
    fn pid_fds_grows_past_stale_snapshot_count() {
        use std::os::fd::AsRawFd;
        // Hold enough fds that the floor-clamped initial buffer (16)
        // provably cannot fit the table — `len() > 16` then demonstrates
        // the doubling retry actually ran, not merely the clamp floor.
        let _held: Vec<std::net::TcpListener> = (0..24)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let marker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let marker_fd = marker.as_raw_fd();
        let fds = platform::pid_fds(std::process::id() as i32, 1).expect("own pid must list fds");
        assert!(
            fds.len() > 16,
            "stale count must grow past the initial cap: {} entries",
            fds.len()
        );
        assert!(
            fds.iter().any(|f| f.proc_fd == marker_fd),
            "the just-bound socket fd must appear"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn checked_proc_lookups_skip_unreaped_zombie() {
        let mut child = std::process::Command::new("/usr/bin/true")
            .spawn()
            .expect("spawn short-lived child");
        let zombie_pid = child.id() as i32;

        // Wait for the child to exit without reaping (`WNOWAIT` preserves the zombie).
        // SAFETY: `siginfo_t` is plain-old-data, so zero-initialization is valid.
        let mut siginfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let wait_rc = loop {
            // SAFETY: `zombie_pid` is our spawned child; `WEXITED | WNOWAIT` waits
            // for termination while leaving the child unreaped in the process table.
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    zombie_pid as libc::id_t,
                    &mut siginfo,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break rc;
        };

        // Sample while still unreaped, then reap before asserting so failures never leak a zombie.
        // SAFETY: `kill(pid, 0)` only checks process-table visibility.
        let kill_rc = unsafe { libc::kill(zombie_pid, 0) };
        let bsd = platform::bsd_info_checked(zombie_pid);
        let fds = platform::pid_fds_checked(zombie_pid, 16);
        let status = child.wait().expect("reap zombie child");

        assert_eq!(wait_rc, 0, "waitid(WNOWAIT) must succeed");
        assert!(status.success());
        assert_eq!(
            kill_rc, 0,
            "unreaped macOS zombie must still satisfy kill(pid, 0) == 0"
        );
        assert!(
            matches!(bsd, Ok(None)),
            "bsd_info_checked must return Ok(None) for unreaped zombie"
        );
        assert!(
            matches!(fds, Ok(None)),
            "pid_fds_checked must return Ok(None) for unreaped zombie"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn socket_fd_info_checked_handles_live_and_gone_fds() {
        use std::os::fd::AsRawFd;

        let pid = std::process::id() as i32;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let sock_fd = listener.as_raw_fd();

        let fds = platform::pid_fds_checked(pid, 1)
            .expect("own pid fd table must be readable")
            .expect("own pid must be live");
        assert!(
            fds.iter().any(|f| f.proc_fd == sock_fd),
            "pid_fds_checked must include the live TcpListener fd"
        );

        let probe = platform::socket_fd_info_checked(pid, sock_fd);
        let Ok(platform::SocketFdProbe::Socket(sfd)) = probe else {
            panic!("expected live TcpListener fd to resolve to SocketFdProbe::Socket");
        };
        assert_eq!(
            sfd.psi.soi_kind,
            libproc::libproc::net_info::SocketInfoKind::Tcp as i32
        );
        // SAFETY: `soi_kind` was verified above to be `SocketInfoKind::Tcp`.
        let lport = unsafe { (sfd.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport as u16).swap_bytes() };
        assert_eq!(lport, addr.port());

        // An unallocated fd (`EBADF`) and a held non-socket fd (`ENOTSOCK`) both map
        // to `FdGone`, avoiding a drop-then-reuse race with parallel tests.
        assert!(matches!(
            platform::socket_fd_info_checked(pid, i32::MAX),
            Ok(platform::SocketFdProbe::FdGone)
        ));
        let non_socket = tempfile::tempfile().unwrap();
        assert!(matches!(
            platform::socket_fd_info_checked(pid, non_socket.as_raw_fd()),
            Ok(platform::SocketFdProbe::FdGone)
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bsd_info_checked_fails_closed_on_eperm() {
        // SAFETY: `geteuid()` is always safe to call.
        if unsafe { libc::geteuid() } != 0 {
            assert!(
                platform::bsd_info_checked(1).is_err(),
                "unprivileged BSDInfo lookup on pid 1 must fail closed"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bsd_info_same_uid_checked_filters_foreign_and_allows_own_uid() {
        // SAFETY: `geteuid()` is always safe to call.
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            assert!(matches!(
                platform::bsd_info_same_uid_checked(1, euid),
                Ok(None)
            ));
        }
        let own_pid = std::process::id() as i32;
        assert!(matches!(
            platform::bsd_info_same_uid_checked(own_pid, euid),
            Ok(Some(info)) if info.pbi_uid == euid
        ));
        assert!(matches!(
            platform::bsd_info_same_uid_checked(own_pid, euid.wrapping_add(1)),
            Ok(None)
        ));
        // Passing `-1` returns `Ok(None)` (`ESRCH`) or `Err(())`, never `Ok(Some(_))`.
        assert!(!matches!(
            platform::bsd_info_same_uid_checked(-1, euid),
            Ok(Some(_))
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn parse_procargs2_exec_path_handles_valid_and_malformed_buffers() {
        let mut valid = 2i32.to_ne_bytes().to_vec();
        valid.extend_from_slice(b"/Applications/Test.app/Contents/MacOS/Test\0arg0\0arg1\0");
        assert_eq!(
            platform::parse_procargs2_exec_path(&valid).as_deref(),
            Some("/Applications/Test.app/Contents/MacOS/Test")
        );

        assert_eq!(platform::parse_procargs2_exec_path(&[]), None);
        assert_eq!(
            platform::parse_procargs2_exec_path(&1i32.to_ne_bytes()),
            None
        );

        let mut empty_path = 1i32.to_ne_bytes().to_vec();
        empty_path.push(0);
        assert_eq!(platform::parse_procargs2_exec_path(&empty_path), None);

        let mut missing_nul = 1i32.to_ne_bytes().to_vec();
        missing_nul.extend_from_slice(b"/usr/bin/true");
        assert_eq!(platform::parse_procargs2_exec_path(&missing_nul), None);

        let mut invalid_utf8 = 1i32.to_ne_bytes().to_vec();
        invalid_utf8.extend_from_slice(&[0xff, 0xfe, 0]);
        assert_eq!(platform::parse_procargs2_exec_path(&invalid_utf8), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn procargs2_exec_path_resolves_current_process() {
        let pid = std::process::id() as i32;
        let path = platform::procargs2_exec_path(pid)
            .expect("KERN_PROCARGS2 must resolve current test process path");
        let expected = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
            .expect("current_exe must be readable in tests");
        assert_eq!(
            std::path::Path::new(&path)
                .file_name()
                .and_then(|s| s.to_str()),
            Some(expected.as_str())
        );
        assert!(platform::resolve_pid_path(pid).is_some());
    }

    #[test]
    fn finds_self_via_tcp_listener() {
        // Bind a TCP listener on 127.0.0.1:<ephemeral> and then ask
        // `find_process` who owns that endpoint — it must be this test binary.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let info = find_process(Network::Tcp, addr)
            .expect("process lookup should locate the current test process");
        // Win32 process lookup does not populate uid.
        #[cfg(not(target_os = "windows"))]
        assert!(info.uid.is_some(), "uid should be populated");
        // Exact-match guard-rail: the returned name must equal the full test
        // binary filename. On Linux this catches `/proc/<pid>/comm` truncation
        // (TASK_COMM_LEN=16 → 15-char cap) which mangles `<crate>-<16hex>`
        // cargo-test harness names — the bug fixed by 65f19e5.
        let expected = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
            .expect("current_exe should be readable in tests");
        assert_eq!(info.name, expected, "process name must not be truncated");
    }

    #[test]
    fn finds_self_via_udp_socket() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let info = find_process(Network::Udp, addr)
            .expect("process lookup should locate the current test process for UDP");
        assert!(!info.name.is_empty());
    }

    #[test]
    fn tcp_ipv6_lookup() {
        let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let info =
            find_process(Network::Tcp, addr).expect("TCP IPv6 process lookup should succeed");
        assert!(!info.name.is_empty());
    }

    #[test]
    fn udp_ipv6_lookup() {
        let sock = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let info =
            find_process(Network::Udp, addr).expect("UDP IPv6 process lookup should succeed");
        assert!(!info.name.is_empty());
    }

    /// A dual-stack listener sees both kinds of IPv4 client as
    /// `::ffff:127.0.0.1`: an AF_INET socket, and an AF_INET6 one
    /// connected to the mapped address (Java's default). Each is found under
    /// the IPv4 address and under the mapped one. (Windows sockets are not
    /// dual-mode unless asked, so the AF_INET6 client cannot connect there.)
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn both_kinds_of_ipv4_client_are_found() {
        use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
        let listener = TcpListener::bind("[::]:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let loopback = Ipv4Addr::LOCALHOST;
        let ipv4 = TcpStream::connect((loopback, port)).unwrap();
        let ipv6 = TcpStream::connect((loopback.to_ipv6_mapped(), port)).unwrap();
        for (kind, client) in [("AF_INET", &ipv4), ("AF_INET6", &ipv6)] {
            let port = client.local_addr().unwrap().port();
            for ip in [IpAddr::V4(loopback), IpAddr::V6(loopback.to_ipv6_mapped())] {
                assert!(
                    find_process(Network::Tcp, SocketAddr::new(ip, port)).is_some(),
                    "{kind} client looked up as {ip}"
                );
            }
        }
    }

    #[test]
    fn udp_wildcard_binds_match() {
        // UDP sockets typically bind 0.0.0.0:port. A lookup targeting
        // 127.0.0.1:<same_port> should still match via the wildcard rule.
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let actual = sock.local_addr().unwrap();
        // Query with 127.0.0.1 instead of 0.0.0.0 — the row address is
        // unspecified, so the wildcard match path is exercised.
        let target = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            actual.port(),
        );
        let info = find_process(Network::Udp, target)
            .expect("UDP wildcard bind lookup should match via unspecified-address path");
        assert!(!info.name.is_empty());
    }

    #[test]
    fn unknown_endpoint_returns_none() {
        // Port 1 is reserved and should not be bound by any test-run process.
        let fake = "127.0.0.1:1".parse().unwrap();
        assert!(find_process(Network::Tcp, fake).is_none());
    }

    /// The blocking-pool wrapper must return exactly what the synchronous
    /// scan returns for the same endpoint (issue #515).
    #[tokio::test]
    async fn find_process_async_parity() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let sync = find_process(Network::Tcp, addr);
        let async_result = find_process_async(Network::Tcp, addr).await;
        assert_eq!(sync.is_some(), async_result.is_some());
        if let (Some(s), Some(a)) = (sync, async_result) {
            assert_eq!(s.name, a.name);
            assert_eq!(s.path, a.path);
            assert_eq!(s.uid, a.uid);
        }
    }

    /// The Linux cache layer itself (issue #515). `sock_table`'s slots are
    /// shared process-wide, so fixture coverage goes through the pure
    /// parser rather than the cache — populating a slot with fixture data
    /// would poison parallel tests for `TABLE_TTL`.
    #[cfg(target_os = "linux")]
    mod linux_cache {
        use super::super::platform;
        use std::io::Write;

        #[test]
        fn parse_proc_net_reads_fixture() {
            let mut f = tempfile::NamedTempFile::new().unwrap();
            // Header line + one row: 127.0.0.1:8080 (0100007F:1F90), uid 0,
            // inode 4242.
            writeln!(
                f,
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when \
                 retrnsmt   uid  timeout inode"
            )
            .unwrap();
            writeln!(
                f,
                "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 \
                 00000000     0        0 4242 1 0000000000000000 100 0 0 10 0"
            )
            .unwrap();
            let table = platform::parse_proc_net(f.path().to_str().unwrap(), false)
                .expect("fixture must parse");
            let rows = table.get(&8080).expect("port 8080 row");
            assert_eq!(rows[0].0, "127.0.0.1".parse::<std::net::IpAddr>().unwrap());
            assert_eq!(rows[0].1, 4242, "inode");
            assert_eq!(rows[0].2, 0, "uid");

            // An unreadable path yields None → cached as a lookup miss.
            assert!(platform::parse_proc_net("/nonexistent", false).is_none());
        }

        #[test]
        fn inode_cache_returns_none_for_unknown() {
            // u64::MAX never matches a real inode; the miss is cached.
            assert!(platform::find_pid_by_inode_cached(u64::MAX).is_none());
        }
    }
}

#[cfg(test)]
mod inbound_tests {
    use super::*;

    // The only test that sets the flag: it is process-global and one-way,
    // and the dead-off-platform assertions in meow-rules / meow-tunnel run
    // in other binaries.
    #[test]
    fn inbound_process_info_keeps_process_and_uid_rules_live() {
        enable_inbound_process_info();
        assert!(process_info_available());
        assert!(uid_info_available());
    }
}
