use async_trait::async_trait;
use meow_common::adapter::AppRouteSourceOptions;
use meow_common::health_check::DEFAULT_DELAY_TEST_TIMEOUT_MS;
use meow_common::{
    AdapterType, ChainHealth, ChainTarget, DelayHistory, GroupDisplay, MeowError, Metadata,
    ProviderSlot, Proxy, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result,
};
use rand::Rng as _;
use smol_str::SmolStr;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::lb_health::{
    self, FailoverRecord, GroupHealthSnapshot, GroupHealthStatus, LbHealthHandoff, LbHealthPolicy,
    LbHealthRegistry, MemberHealthSnapshot, MemberProbeStatus,
};
use super::{DialFailureTracker, UsageTracker};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LbStrategy {
    RoundRobin,
    Random,
    ConsistentHashing,
}

impl LbStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round-robin",
            Self::Random => "random",
            Self::ConsistentHashing => "consistent-hashing",
        }
    }
}

pub struct LoadBalanceGroup {
    name: SmolStr,
    static_proxies: Vec<Arc<dyn Proxy>>,
    /// Provider-sourced members (`use:` / `include-all`), each a live
    /// slot whose contents the owning provider swaps on refresh — the
    /// same `ProviderSlot` shape url-test/fallback/selector carry.
    /// Invariant: slots only ever hold leaf adapters (provider payloads
    /// cannot declare groups), so member walks never recurse into another
    /// group's slot guards.
    provider_slots: Vec<ProviderSlot>,
    provider_watches: Vec<tokio::sync::watch::Receiver<u64>>,
    strategy: LbStrategy,
    counter: AtomicUsize,
    /// Group health-check `url:` (upstream `TestUrl`) — pick-time member
    /// eligibility is `alive_for_url(test_url)`, and the sweep/API read it
    /// via `Proxy::test_url`.
    test_url: String,
    expected_status: String,
    interval_secs: u64,
    timeout_ms: u64,
    lazy: bool,
    health: ProxyHealth,
    display: GroupDisplay,
    app_route_source_options: AppRouteSourceOptions,
    usage: UsageTracker,
    /// mihomo `GroupBase.onDialFailed` escalation: repeated member dial
    /// failures mark the member dead between sweeps — an additional
    /// liveness signal on top of the periodic sweep, which probes provider
    /// members too via `member_proxies()` (issue #543).
    dial_failures: DialFailureTracker,
    chain_health: Arc<ChainHealth>,
    health_registry: Option<LbHealthRegistry>,
}

impl LoadBalanceGroup {
    pub fn new(name: &str, proxies: Vec<Arc<dyn Proxy>>, strategy: LbStrategy) -> Self {
        Self::new_with_providers(name, proxies, strategy, Vec::new())
    }

    pub fn new_with_providers(
        name: &str,
        proxies: Vec<Arc<dyn Proxy>>,
        strategy: LbStrategy,
        slots: Vec<ProviderSlot>,
    ) -> Self {
        Self {
            name: SmolStr::from(name),
            static_proxies: proxies,
            provider_slots: slots,
            provider_watches: Vec::new(),
            strategy,
            counter: AtomicUsize::new(0),
            test_url: "https://www.gstatic.com/generate_204".to_string(),
            expected_status: String::new(),
            interval_secs: 300,
            timeout_ms: DEFAULT_DELAY_TEST_TIMEOUT_MS,
            lazy: false,
            health: ProxyHealth::new(),
            display: GroupDisplay::default(),
            app_route_source_options: AppRouteSourceOptions::default(),
            usage: UsageTracker::new(),
            dial_failures: DialFailureTracker::new(),
            chain_health: Arc::default(),
            health_registry: None,
        }
    }

    /// Visit every member in canonical order — static `proxies:` entries
    /// first, then each provider slot under its read guard (the same order
    /// url-test/selector enumerate). `f` returning `false` stops the walk.
    fn for_each_member(&self, mut f: impl FnMut(&Arc<dyn Proxy>) -> bool) {
        for p in &self.static_proxies {
            if !f(p) {
                return;
            }
        }
        for slot in &self.provider_slots {
            let guard = super::read_provider_slot(slot);
            for p in guard.iter() {
                if !f(p) {
                    return;
                }
            }
        }
    }

    fn any_member(&self, mut pred: impl FnMut(&Arc<dyn Proxy>) -> bool) -> bool {
        let mut hit = false;
        self.for_each_member(|p| {
            hit = pred(p);
            !hit
        });
        hit
    }

    /// First alive member in canonical order (for `current()`/`delay_history`).
    fn first_alive_member(&self) -> Option<Arc<dyn Proxy>> {
        let mut out = None;
        self.for_each_member(|p| {
            let alive = if self.health_registry.is_some() {
                self.eligible(p, false)
            } else {
                p.alive()
            };
            if alive {
                out = Some(Arc::clone(p));
                false
            } else {
                true
            }
        });
        out
    }

    /// Smallest positive delay across alive members (0 = none measured).
    fn min_alive_delay(&self, mut delay: impl FnMut(&Arc<dyn Proxy>) -> u16) -> u16 {
        let mut best = 0u16;
        self.for_each_member(|p| {
            let d = if let Some(reg) = &self.health_registry {
                reg.last_delay_if_healthy(p).unwrap_or(0)
            } else if p.alive() {
                delay(p)
            } else {
                0
            };
            if d > 0 && (best == 0 || d < best) {
                best = d;
            }
            true
        });
        best
    }

    /// Attach the group health-check `url:` (upstream `TestUrl`). Member
    /// eligibility on every pick is `alive_for_url(test_url)`, and the
    /// sweep/API read it via `Proxy::test_url` (issue #621).
    #[must_use]
    pub fn with_test_url(mut self, test_url: String) -> Self {
        self.test_url = test_url;
        self
    }

    /// Attach the group-level `expected-status` probe expression
    /// (upstream `GroupCommonOption`; the health sweep reads it via
    /// `Proxy::expected_status`).
    #[must_use]
    pub fn with_expected_status(mut self, expected_status: String) -> Self {
        self.expected_status = expected_status;
        self
    }

    /// Attach the group's `hidden:` / `icon:` keys, which `GET /proxies`
    /// reports on the group.
    #[must_use]
    pub fn with_display(mut self, display: GroupDisplay) -> Self {
        self.display = display;
        self
    }

    #[must_use]
    pub fn with_app_route_source_options(mut self, options: AppRouteSourceOptions) -> Self {
        self.app_route_source_options = options;
        self
    }

    #[must_use]
    pub fn with_health_policy(mut self, policy: LbHealthPolicy) -> Self {
        self.health_registry = Some(LbHealthRegistry::new(policy));
        self
    }

    #[must_use]
    pub fn with_probe_timing(mut self, interval_secs: u64, timeout_ms: u64, lazy: bool) -> Self {
        self.interval_secs = interval_secs;
        self.timeout_ms = timeout_ms;
        self.lazy = lazy;
        self
    }

    #[must_use]
    pub fn with_provider_watches(
        mut self,
        watches: Vec<tokio::sync::watch::Receiver<u64>>,
    ) -> Self {
        self.provider_watches = watches;
        self
    }

    pub fn has_health_policy(&self) -> bool {
        self.health_registry.is_some()
    }

    pub fn health_policy(&self) -> Option<&LbHealthPolicy> {
        self.health_registry.as_ref().map(LbHealthRegistry::policy)
    }

    pub fn probe_wake(&self) -> Option<&Arc<tokio::sync::Notify>> {
        self.health_registry
            .as_ref()
            .map(LbHealthRegistry::probe_wake)
    }

    pub fn provider_watches(&self) -> &[tokio::sync::watch::Receiver<u64>] {
        &self.provider_watches
    }

    pub fn probe_timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms.max(1))
    }

    pub fn sync_health_members(&self) -> usize {
        let Some(reg) = &self.health_registry else {
            return 0;
        };
        let members = self.member_proxies().unwrap_or_default();
        reg.sync_members(&members).len()
    }

    pub async fn probe_pending_initial(&self, timeout: Duration) -> Option<Duration> {
        let reg = self.health_registry.as_ref()?;
        let members = self.member_proxies().unwrap_or_default();
        let candidates = reg.sync_members(&members);
        if !candidates.is_empty() {
            let expected =
                (!self.expected_status.is_empty()).then_some(self.expected_status.as_str());
            reg.probe_candidates(candidates, &self.test_url, expected, timeout)
                .await;
        }
        reg.next_pending_delay()
    }

    pub async fn run_periodic_health_sweep(
        &self,
        timeout: Duration,
    ) -> (usize, usize, Option<Duration>) {
        let Some(reg) = &self.health_registry else {
            return (0, 0, None);
        };
        let members = self.member_proxies().unwrap_or_default();
        let candidates = reg.all_candidates(&members);
        let total = candidates.len();
        let expected = (!self.expected_status.is_empty()).then_some(self.expected_status.as_str());
        let passed = reg
            .probe_candidates(candidates, &self.test_url, expected, timeout)
            .await;
        (passed, total, reg.next_pending_delay())
    }

    pub async fn run_due_retests(
        &self,
        timeout: Duration,
        include_probing: bool,
    ) -> Option<Duration> {
        let reg = self.health_registry.as_ref()?;
        let members = self.member_proxies().unwrap_or_default();
        let candidates = reg.drain_due_retests(&members, include_probing);
        if !candidates.is_empty() {
            let expected =
                (!self.expected_status.is_empty()).then_some(self.expected_status.as_str());
            reg.probe_candidates(candidates, &self.test_url, expected, timeout)
                .await;
        }
        reg.next_pending_delay()
    }

    pub fn next_retest_delay(&self) -> Option<Duration> {
        self.health_registry
            .as_ref()
            .and_then(LbHealthRegistry::next_pending_delay)
    }

    pub fn health_snapshot(&self) -> GroupHealthSnapshot {
        let members = self.member_proxies().unwrap_or_default();
        if let Some(reg) = &self.health_registry {
            return reg.snapshot(
                lb_health::GroupSnapshotMeta {
                    group_name: &self.name,
                    strategy: self.strategy.as_str(),
                    probe_url: &self.test_url,
                    expected_status: &self.expected_status,
                    interval_secs: self.interval_secs,
                    timeout_ms: self.timeout_ms,
                    lazy: self.lazy,
                },
                &members,
            );
        }

        let mut healthy_count = 0usize;
        let mut evicted_count = 0usize;
        let mut member_snaps = Vec::with_capacity(members.len());
        for proxy in &members {
            let (key, source_label, _) = lb_health::member_identity(proxy);
            let alive = proxy.alive_for_url(&self.test_url);
            if alive {
                healthy_count += 1;
            } else {
                evicted_count += 1;
            }
            let delay = proxy.last_delay_for_url(&self.test_url);
            let history = proxy.delay_history();
            let last_checked_at = history.last().map(|h| h.time);
            member_snaps.push(MemberHealthSnapshot {
                source: key.source,
                source_label,
                name: key.name,
                adapter_type: proxy.adapter_type(),
                udp: proxy.support_udp(),
                status: if alive {
                    MemberProbeStatus::Healthy
                } else {
                    MemberProbeStatus::Evicted
                },
                consecutive_successes: u32::from(alive),
                consecutive_failures: u32::from(!alive),
                last_delay_ms: (delay > 0).then_some(delay),
                last_error: (!alive).then(|| "probe failed".to_string()),
                last_checked_at,
                reason: None,
            });
        }
        let matched_count = member_snaps.len();
        let group_status = if matched_count == 0 {
            GroupHealthStatus::NoMatchedNodes
        } else if healthy_count > 0 {
            GroupHealthStatus::Available
        } else {
            GroupHealthStatus::NoHealthyNodes
        };
        GroupHealthSnapshot {
            group: self.name.clone(),
            strategy: self.strategy.as_str(),
            health_policy_enabled: false,
            probe_url: self.test_url.clone(),
            expected_status: self.expected_status.clone(),
            interval_secs: self.interval_secs,
            timeout_ms: self.timeout_ms,
            lazy: self.lazy,
            matched_count,
            healthy_count,
            probing_count: 0,
            evicted_count,
            group_status,
            members: member_snaps,
            last_failover: None,
        }
    }

    pub async fn manual_retest(
        &self,
        target: Option<(&str, &str)>,
        timeout: Option<Duration>,
    ) -> std::result::Result<GroupHealthSnapshot, String> {
        let members = self.member_proxies().unwrap_or_default();
        let effective_timeout = timeout.unwrap_or_else(|| self.probe_timeout());
        let expected = (!self.expected_status.is_empty()).then_some(self.expected_status.as_str());

        if let Some(reg) = &self.health_registry {
            let mut candidates = reg.all_candidates(&members);
            if let Some((source, name)) = target {
                candidates.retain(|c| c.key.source == source && c.key.name == name);
                if candidates.is_empty() {
                    return Err(format!(
                        "member (source='{source}', name='{name}') not found in group '{}'",
                        self.name
                    ));
                }
            }
            reg.probe_candidates(candidates, &self.test_url, expected, effective_timeout)
                .await;
            return Ok(self.health_snapshot());
        }

        let mut legacy_targets = Vec::new();
        for proxy in &members {
            let (key, _, _) = lb_health::member_identity(proxy);
            if let Some((source, name)) = target {
                if key.source != source || key.name != name {
                    continue;
                }
            }
            legacy_targets.push((proxy.name().to_string(), Arc::clone(proxy)));
        }
        if let Some((source, name)) = target {
            if legacy_targets.is_empty() {
                return Err(format!(
                    "member (source='{source}', name='{name}') not found in group '{}'",
                    self.name
                ));
            }
        }
        let _ = crate::health::probe_many_bounded(
            legacy_targets,
            &self.test_url,
            expected,
            effective_timeout,
            crate::health::PROVIDER_HEALTHCHECK_CONCURRENCY,
        )
        .await;
        Ok(self.health_snapshot())
    }

    pub fn prepare_handoff(&self, prior: &Self) -> Option<LbHealthHandoff> {
        let next_reg = self.health_registry.as_ref()?;
        let prior_reg = prior.health_registry.as_ref()?;
        if self.test_url != prior.test_url
            || self.expected_status != prior.expected_status
            || next_reg.policy() != prior_reg.policy()
        {
            return None;
        }
        Some(prior_reg.export_handoff())
    }

    pub fn install_handoff(&self, handoff: LbHealthHandoff) {
        if let Some(reg) = &self.health_registry {
            let members = self.member_proxies().unwrap_or_default();
            reg.install_handoff(handoff, &members);
        }
    }

    /// Select a proxy from the alive set for a TCP connection.
    ///
    /// Returns `None` if no alive proxy exists.
    ///
    /// TODO(perf M2): cache alive-set or use a pre-filtered index if profiling shows this hot
    pub fn select(&self, metadata: &Metadata) -> Option<Arc<dyn Proxy>> {
        self.pick(metadata, false, true)
    }

    fn select_udp(&self, metadata: &Metadata) -> Option<Arc<dyn Proxy>> {
        self.pick(metadata, true, true)
    }

    /// Eligibility for a pick: alive for the group's test URL (or healthy in
    /// the group-isolated `LbHealthRegistry` when `health_policy` is active),
    /// and UDP-capable when the pick is for a UDP flow.
    fn eligible(&self, p: &Arc<dyn Proxy>, udp_only: bool) -> bool {
        let healthy = match &self.health_registry {
            Some(reg) => reg.is_healthy(p),
            None => p.alive_for_url(&self.test_url),
        };
        healthy && (!udp_only || p.support_udp())
    }

    /// One immutable member snapshot per pick — statics first, then each
    /// provider slot's current contents. The previous two-pass form
    /// (count eligible, then re-walk under fresh slot read-guards) could
    /// observe a member death or a provider-slot swap between passes and
    /// shift the pick or yield `None` for one dial (issue #621).
    fn pick(&self, metadata: &Metadata, udp_only: bool, advance: bool) -> Option<Arc<dyn Proxy>> {
        self.pick_excluding(metadata, udp_only, advance, &[])
    }

    /// The TCP pick, or for a `dialer-proxy` front hop the strategy's pick
    /// among the members not blocked for its target. With every eligible
    /// member blocked, the plain pick stands (see `front_hop_pick`).
    fn pick_for(
        &self,
        metadata: &Metadata,
        advance: bool,
    ) -> Option<(Arc<dyn Proxy>, Option<ChainTarget>)> {
        let Some(target) = super::front_hop_target(&self.chain_health, metadata, advance) else {
            return self.pick(metadata, false, advance).map(|p| (p, None));
        };
        let blocked = self.chain_health.blocked(&target);
        let pick = if blocked.is_empty() {
            None
        } else {
            self.pick_excluding(metadata, false, advance, &blocked)
        };
        let pick = pick.or_else(|| self.pick(metadata, false, advance))?;
        Some((pick, Some(target)))
    }

    /// [`Self::pick`] over the eligible members not named in `blocked`.
    fn pick_excluding(
        &self,
        metadata: &Metadata,
        udp_only: bool,
        advance: bool,
        blocked: &[(SmolStr, Duration)],
    ) -> Option<Arc<dyn Proxy>> {
        let usable = |p: &Arc<dyn Proxy>| {
            self.eligible(p, udp_only) && !blocked.iter().any(|(name, _)| name == p.name())
        };
        let members = self.member_proxies().unwrap_or_default();
        self.pick_index(metadata, advance, members.len(), |i| usable(&members[i]))
            .map(|i| Arc::clone(&members[i]))
    }

    pub(super) fn pick_index(
        &self,
        metadata: &Metadata,
        advance: bool,
        count: usize,
        usable: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        match self.strategy {
            LbStrategy::RoundRobin => {
                // Evaluate eligibility once: a health flag can flip between
                // a count pass and a pick pass, which would shrink the set
                // under `c % old_len` and yield `None` for a dial that had
                // live members (issue #621 review).
                let eligible: Vec<usize> = (0..count).filter(|&i| usable(i)).collect();
                if eligible.is_empty() {
                    return None;
                }
                // `advance=false` is the match-time peek (`Unwrap(metadata,
                // false)` upstream): round-robin reads the counter without
                // committing it.
                let c = if advance {
                    self.counter.fetch_add(1, Ordering::Relaxed)
                } else {
                    self.counter.load(Ordering::Relaxed)
                };
                Some(eligible[c % eligible.len()])
            }
            LbStrategy::Random => {
                let eligible: Vec<usize> = (0..count).filter(|&i| usable(i)).collect();
                if eligible.is_empty() {
                    return None;
                }
                let idx = rand::rng().random_range(0..eligible.len());
                Some(eligible[idx])
            }
            LbStrategy::ConsistentHashing => {
                // mihomo `strategyConsistentHashing`: jump-hash the
                // destination key over the FULL member list; on an
                // ineligible member retry with the incremented hash, up
                // to five times, then fall back to a linear scan
                // (adapter/outbound/loadbalance.go).
                if count == 0 {
                    return None;
                }
                let mut key = fnv1a64(get_key(metadata).as_bytes());
                for _ in 0..5 {
                    let idx = jump_hash(key, count) as usize;
                    if usable(idx) {
                        return Some(idx);
                    }
                    key = key.wrapping_add(1);
                }
                (0..count).find(|&i| usable(i))
            }
        }
    }

    pub(super) fn advance_app_route(&self) {
        if matches!(self.strategy, LbStrategy::RoundRobin) {
            self.counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn pick_failover_member(
        &self,
        metadata: &Metadata,
        preferred: &Arc<dyn Proxy>,
        blocked: &[(SmolStr, Duration)],
    ) -> Option<Arc<dyn Proxy>> {
        let members = self.member_proxies().unwrap_or_default();
        let (preferred_key, _, _) = lb_health::member_identity(preferred);
        let usable = |p: &Arc<dyn Proxy>| {
            self.eligible(p, false)
                && !blocked.iter().any(|(name, _)| name == p.name())
                && lb_health::member_identity(p).0 != preferred_key
        };
        match self.strategy {
            LbStrategy::RoundRobin => {
                let count = members.len();
                if count == 0 {
                    return None;
                }
                let start = members
                    .iter()
                    .position(|p| lb_health::member_identity(p).0 == preferred_key)
                    .map_or(0, |pos| (pos + 1) % count);
                (0..count)
                    .map(|off| (start + off) % count)
                    .find(|&i| usable(&members[i]))
                    .map(|i| Arc::clone(&members[i]))
            }
            LbStrategy::Random => {
                let eligible: Vec<usize> = (0..members.len())
                    .filter(|&i| usable(&members[i]))
                    .collect();
                if eligible.is_empty() {
                    return None;
                }
                let idx = rand::rng().random_range(0..eligible.len());
                Some(Arc::clone(&members[eligible[idx]]))
            }
            LbStrategy::ConsistentHashing => {
                let count = members.len();
                if count == 0 {
                    return None;
                }
                let mut key = fnv1a64(get_key(metadata).as_bytes());
                for _ in 0..5 {
                    let idx = jump_hash(key, count) as usize;
                    if usable(&members[idx]) {
                        return Some(Arc::clone(&members[idx]));
                    }
                    key = key.wrapping_add(1);
                }
                (0..count)
                    .find(|&i| usable(&members[i]))
                    .map(|i| Arc::clone(&members[i]))
            }
        }
    }

    fn handle_policy_dial_failure(
        &self,
        reg: &LbHealthRegistry,
        member: &Arc<dyn Proxy>,
        err: &MeowError,
    ) {
        if is_exempt_from_member_health(member)
            || err.is_capability_error()
            || err.is_local_resource_error()
            || is_explicit_target_rejection(err)
        {
            return;
        }
        if reg.policy().evict_on_refused && is_proxy_connection_refused(err) {
            reg.evict_immediately(member, err.to_string());
        } else {
            let (key, _, _) = lb_health::member_identity(member);
            reg.request_retest(key, Duration::ZERO);
        }
    }
}

fn is_exempt_from_member_health(member: &Arc<dyn Proxy>) -> bool {
    matches!(
        member.adapter_type(),
        AdapterType::Direct
            | AdapterType::Compatible
            | AdapterType::Reject
            | AdapterType::RejectDrop
            | AdapterType::Pass
            | AdapterType::PassRule
    )
}

fn is_explicit_target_rejection(err: &MeowError) -> bool {
    match err {
        MeowError::Socks5ConnectFailed(0x02 | 0x05)
        | MeowError::HttpConnectFailed(403 | 404 | 410 | 451) => true,
        MeowError::RelayHopFailed { source, .. } => is_explicit_target_rejection(source),
        _ => false,
    }
}

fn is_proxy_connection_refused(err: &MeowError) -> bool {
    if is_explicit_target_rejection(err)
        || err.is_capability_error()
        || err.is_local_resource_error()
    {
        return false;
    }
    err.is_io_kind(std::io::ErrorKind::ConnectionRefused)
        || err
            .to_string()
            .to_ascii_lowercase()
            .contains("connection refused")
}

/// Wait until any live provider watch updates. Closed watches are pruned so
/// dropped senders never cause a busy wake loop.
pub async fn wait_any_provider_watch(watches: &mut Vec<tokio::sync::watch::Receiver<u64>>) {
    loop {
        if watches.is_empty() {
            std::future::pending::<()>().await;
        }
        let (res, idx) = {
            let futs: Vec<_> = watches
                .iter_mut()
                .map(|rx| Box::pin(rx.changed()))
                .collect();
            let (res, idx, _) = futures::future::select_all(futs).await;
            (res, idx)
        };
        if res.is_ok() {
            return;
        }
        watches.swap_remove(idx);
    }
}

/// mihomo `getKey`: the consistent-hashing key derives from the
/// *destination*, not the client. An IP-literal host is used verbatim, a
/// domain is reduced to its eTLD+1 (`a.b.example.co.uk` → `example.co.uk`,
/// so all of a registrable domain's hosts share one member), and anything
/// else falls back to `dst_ip` (empty when neither exists — every such
/// connection then lands on the same member, deterministic not random).
///
/// Without the `public-suffix` feature (the `minimal` profile) the eTLD+1
/// is approximated by the last two labels, so every `*.co.uk` host shares
/// one key: the mapping stays deterministic, only less evenly spread.
fn get_key(metadata: &Metadata) -> String {
    if !metadata.host.is_empty() {
        if metadata.host.parse::<IpAddr>().is_ok() {
            return metadata.host.to_string();
        }
        // Lowercasing is a deliberate improvement, not upstream parity —
        // Go's publicsuffix lookup is case-sensitive, so `getKey` there
        // returns the mixed-case eTLD+1; DNS is case-insensitive, so
        // folding first groups `WWW.Example.COM` with `example.com`
        // instead of splitting them across members. Unreachable in
        // practice either way: every ingress already lowercases `host`.
        //
        // A host still carrying a port/brackets (`example.com:443`,
        // `[::1]`) isn't a bare domain. Upstream's helper *succeeds* on
        // dotted ones (wildcard rule → the whole `domain:port` string
        // becomes the key) and only fails on single-label port strings —
        // we instead fall back to `dst_ip`, which keeps the destination
        // keyed rather than inventing a suffix. Defensive: no ingress
        // leaves a port in `host` today.
        let lower = metadata.host.to_ascii_lowercase();
        if !lower.contains(':') {
            if let Some(domain) = registrable_domain(&lower) {
                return domain.to_string();
            }
        }
    }
    metadata.dst_ip.map(|ip| ip.to_string()).unwrap_or_default()
}

#[cfg(feature = "public-suffix")]
fn registrable_domain(host: &str) -> Option<&str> {
    psl::domain_str(host)
}

/// The last two labels of `host` (a trailing dot trimmed, like psl), or
/// `None` for a single label, which has no registrable domain.
#[cfg(not(feature = "public-suffix"))]
fn registrable_domain(host: &str) -> Option<&str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let mut dots = host.rmatch_indices('.').map(|(i, _)| i);
    let last = dots.next()?;
    if last == 0 || last + 1 == host.len() {
        return None;
    }
    Some(dots.next().map_or(host, |i| &host[i + 1..]))
}

/// FNV-1a 64-bit over the destination key. Upstream hashes with
/// `utils.MapHash` (Go `maphash`, seeded per process — its assignments are
/// deliberately *not* reproducible across restarts), so parity targets the
/// key derivation and selection structure, not bit-identical buckets; a
/// fixed 64-bit hash gives us the stable cross-restart mapping upstream
/// itself cannot offer.
fn fnv1a64(data: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &byte in data {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// Lamping–Veach jump consistent hash — a direct port of mihomo's
/// `jumpHash` (adapter/outbound/loadbalance.go): same 64-bit LCG state and
/// the same float64 bucket arithmetic, so identical keys land on identical
/// bucket indices for a given member count.
fn jump_hash(mut key: u64, buckets: usize) -> u32 {
    if buckets == 0 {
        return 0;
    }
    let (mut b, mut j) = (-1i64, 0i64);
    while j < buckets as i64 {
        b = j;
        key = key.wrapping_mul(2862933555777941757).wrapping_add(1);
        j = ((b + 1) as f64 * ((1u64 << 31) as f64 / ((key >> 33) + 1) as f64)) as i64;
    }
    b as u32
}

#[async_trait]
impl ProxyAdapter for LoadBalanceGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::LoadBalance
    }

    fn addr(&self) -> &str {
        ""
    }

    fn support_udp(&self) -> bool {
        // Mirror the UDP pick's eligibility filter: a member ineligible at
        // pick time cannot be picked, so it must not advertise capability
        // either — otherwise an empty `select_udp` would surface as
        // NoProxyAvailable (a real failure) instead of the capability
        // refusal it is.
        self.any_member(|p| self.eligible(p, true))
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        self.usage.touch_user_traffic(metadata);
        let (proxy, front_hop) = self
            .pick_for(metadata, true)
            .ok_or(MeowError::NoProxyAvailable)?;
        if let Some(target) = &front_hop {
            super::note_front_hop_member(&self.chain_health, target, &proxy);
        }
        let Some(reg) = &self.health_registry else {
            let attempt = super::DialAttempt::new(&self.name, &self.dial_failures, &proxy);
            let conn = attempt.run(proxy.dial_tcp(metadata)).await?;
            return Ok(match front_hop {
                Some(target) => {
                    super::watch_front_hop(conn, &self.name, &self.chain_health, target, &proxy)
                }
                None => conn,
            });
        };

        let deadline = meow_common::dial::dial_deadline();
        struct PolicyDeadlineGuard<'a> {
            reg: &'a LbHealthRegistry,
            member: &'a Arc<dyn Proxy>,
            deadline: Option<tokio::time::Instant>,
        }
        impl Drop for PolicyDeadlineGuard<'_> {
            fn drop(&mut self) {
                if self
                    .deadline
                    .is_some_and(|d| tokio::time::Instant::now() >= d)
                {
                    let (key, _, _) = lb_health::member_identity(self.member);
                    self.reg.request_retest(key, Duration::ZERO);
                }
            }
        }

        let mut drop_guard = PolicyDeadlineGuard {
            reg,
            member: &proxy,
            deadline,
        };
        let (result, front_failed, _) =
            super::dial_scoped(&self.name, &proxy, deadline, proxy.dial_tcp(metadata)).await;
        drop_guard.deadline = None;

        let err = match result {
            Ok(conn) => {
                return Ok(match front_hop {
                    Some(target) => {
                        super::watch_front_hop(conn, &self.name, &self.chain_health, target, &proxy)
                    }
                    None => conn,
                });
            }
            Err(err) => err,
        };

        if front_failed {
            return Err(err);
        }

        self.handle_policy_dial_failure(reg, &proxy, &err);

        let node_attributable = !err.is_capability_error()
            && !err.is_local_resource_error()
            && !is_explicit_target_rejection(&err);
        let within_budget = deadline.is_none_or(|d| tokio::time::Instant::now() < d);

        if node_attributable && reg.policy().dial_failover && within_budget {
            let blocked = front_hop
                .as_ref()
                .map(|target| self.chain_health.blocked(target))
                .unwrap_or_default();
            if let Some(alt) = self.pick_failover_member(metadata, &proxy, &blocked) {
                if let Some(target) = &front_hop {
                    super::note_front_hop_member(&self.chain_health, target, &alt);
                }
                let mut alt_guard = PolicyDeadlineGuard {
                    reg,
                    member: &alt,
                    deadline,
                };
                let (alt_res, alt_front_failed, _) =
                    super::dial_scoped(&self.name, &alt, deadline, alt.dial_tcp(metadata)).await;
                alt_guard.deadline = None;

                let (from_key, _, _) = lb_health::member_identity(&proxy);
                let (to_key, _, _) = lb_health::member_identity(&alt);
                reg.record_failover(FailoverRecord {
                    at: SystemTime::now(),
                    from_source: from_key.source,
                    from_name: from_key.name,
                    to_source: to_key.source,
                    to_name: to_key.name,
                    reason: err.to_string(),
                    succeeded: alt_res.is_ok(),
                });

                return match alt_res {
                    Ok(conn) => Ok(match front_hop {
                        Some(target) => super::watch_front_hop(
                            conn,
                            &self.name,
                            &self.chain_health,
                            target,
                            &alt,
                        ),
                        None => conn,
                    }),
                    Err(alt_err) => {
                        if !alt_front_failed {
                            self.handle_policy_dial_failure(reg, &alt, &alt_err);
                        }
                        Err(alt_err)
                    }
                };
            }
        }

        Err(err)
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        self.usage.touch_user_traffic(metadata);
        // An empty UDP pick with alive members is a capability refusal
        // (nothing alive can carry UDP), not an availability failure —
        // keep the class exempt from dead-marking like a leaf's refusal.
        let lease_key = self as *const Self as usize;
        let proxy = super::udp_pick_with_lease(lease_key, || self.select_udp(metadata))
            .ok_or_else(|| {
                if self.any_member(|p| self.eligible(p, false)) {
                    MeowError::NotSupported(format!(
                        "load-balance {}: no alive member can carry UDP",
                        self.name
                    ))
                } else {
                    MeowError::NoProxyAvailable
                }
            })?;
        let Some(reg) = &self.health_registry else {
            let attempt = super::DialAttempt::new(&self.name, &self.dial_failures, &proxy);
            return attempt.run(proxy.dial_udp(metadata)).await;
        };
        let deadline = meow_common::dial::dial_deadline();
        let (result, front_failed, _) =
            super::dial_scoped(&self.name, &proxy, deadline, proxy.dial_udp(metadata)).await;
        if let Err(err) = &result {
            if !front_failed {
                self.handle_policy_dial_failure(reg, &proxy, err);
            }
        }
        result
    }

    fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        if touch {
            self.usage.touch_user_traffic(metadata);
        }
        // Peek the same member space the upcoming dial uses: UDP flows pick
        // from UDP-capable members only (upstream LB does not filter by UDP,
        // so this asymmetry is local — keep probe and dial consistent).
        if metadata.network == meow_common::Network::Udp {
            if touch {
                let lease_key = self as *const Self as usize;
                return super::udp_pick_with_lease(lease_key, || self.pick(metadata, true, true));
            }
            return self.pick(metadata, true, false);
        }
        self.pick_for(metadata, touch).map(|(pick, _)| pick)
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Proxy for LoadBalanceGroup {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn alive(&self) -> bool {
        // Own `health` bit AND delegated member liveness — see
        // `FallbackGroup::alive` (issue #681).
        if self.health_registry.is_some() {
            return self.health.alive() && self.any_member(|p| self.eligible(p, false));
        }
        self.health.alive() && self.any_member(|p| p.alive())
    }

    fn alive_for_url(&self, url: &str) -> bool {
        if self.health_registry.is_some() {
            return self.alive();
        }
        self.health.alive() && self.any_member(|p| p.alive_for_url(url))
    }

    /// Mirror `support_udp`'s member-set resolution with the marker in
    /// place of the capability bit: a chained member can never satisfy
    /// `eligible(p, true)` — its own `support_udp` is `false` — so the
    /// question the probe needs answered is whether a member the UDP
    /// pick *would have considered* (alive for the group's test URL, the
    /// same eligibility filter minus `support_udp`) is chained
    /// non-transparent. `false` for a member set without one: the slide
    /// is the safe failure side (issue #969).
    fn is_dialer_proxy_non_transparent(&self) -> bool {
        self.any_member(|p| self.eligible(p, false) && p.is_dialer_proxy_non_transparent())
    }

    fn fail_closed_udp(&self) -> bool {
        self.health_registry.is_some()
    }

    fn last_delay(&self) -> u16 {
        self.min_alive_delay(|p| p.last_delay())
    }

    fn last_delay_for_url(&self, url: &str) -> u16 {
        self.min_alive_delay(|p| p.last_delay_for_url(url))
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.first_alive_member()
            .map(|p| p.delay_history())
            .unwrap_or_default()
    }

    fn members(&self) -> Option<Vec<String>> {
        let mut out = Vec::new();
        self.for_each_member(|p| {
            out.push(p.name().to_string());
            true
        });
        Some(out)
    }

    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        let mut out = Vec::new();
        self.for_each_member(|p| {
            out.push(Arc::clone(p));
            true
        });
        Some(out)
    }

    fn current(&self) -> Option<String> {
        // For load-balance, no single "current" proxy; return first alive for API compat.
        self.first_alive_member().map(|p| p.name().to_string())
    }

    fn test_url(&self) -> Option<&str> {
        Some(&self.test_url)
    }

    fn expected_status(&self) -> Option<&str> {
        Some(&self.expected_status)
    }

    fn group_display(&self) -> Option<&GroupDisplay> {
        Some(&self.display)
    }

    fn app_route_source_options(&self) -> Option<&AppRouteSourceOptions> {
        Some(&self.app_route_source_options)
    }

    fn record_use(&self, metadata: &Metadata) {
        self.usage.touch_user_traffic(metadata);
    }

    fn usage_generation(&self) -> u64 {
        self.usage.generation()
    }

    fn chain_health(&self) -> Option<&Arc<ChainHealth>> {
        Some(&self.chain_health)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::test_support::MockProxy;
    use meow_common::{ConnType, DnsMode, Network};
    use smol_str::SmolStr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn meta_no_src() -> Metadata {
        Metadata {
            src_ip: None,
            ..Metadata::default()
        }
    }

    /// Destination-domain metadata — the consistent-hashing key derives
    /// from the destination (mihomo `getKey`), not the client.
    fn meta_dst_host(host: &str) -> Metadata {
        Metadata {
            host: SmolStr::from(host),
            network: Network::Tcp,
            conn_type: ConnType::Http,
            dst_port: 443,
            dns_mode: DnsMode::Normal,
            ..Metadata::default()
        }
    }

    fn make_rr(proxies: Vec<Arc<dyn Proxy>>) -> LoadBalanceGroup {
        LoadBalanceGroup::new("test-lb", proxies, LbStrategy::RoundRobin)
    }

    fn make_ch(proxies: Vec<Arc<dyn Proxy>>) -> LoadBalanceGroup {
        LoadBalanceGroup::new("test-lb", proxies, LbStrategy::ConsistentHashing)
    }

    // ─── D. Hash primitives (mihomo getKey + jumpHash) ───────────────────────

    #[test]
    fn fnv1a64_known_vectors() {
        // Known-answer vectors for the inline FNV-1a 64-bit hash feeding
        // jump_hash (consistent hashing).
        let cases: &[(&str, &[u8], u64)] = &[
            ("empty input (offset basis)", &[], 0xcbf2_9ce4_8422_2325),
            ("single null byte", &[0x00], 0xaf63_bd4c_8601_b7df),
            ("example.com", b"example.com", 0x5768_4663_4e27_14c6),
        ];

        let mut failures = Vec::new();
        for (label, input, expected) in cases {
            let got = fnv1a64(input);
            if got != *expected {
                failures.push(format!(
                    "{label}: fnv1a64({input:?}) = {got:#018x}, expected {expected:#018x}"
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "FNV-1a-64 vector mismatches:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn jump_hash_stays_in_range() {
        for key in [
            0u64,
            1,
            u64::MAX,
            fnv1a64(b"example.com"),
            fnv1a64(b"203.0.113.7"),
        ] {
            for buckets in 1..=8usize {
                let idx = jump_hash(key, buckets) as usize;
                assert!(idx < buckets, "jump_hash({key}, {buckets}) = {idx}");
            }
        }
    }

    #[test]
    fn jump_hash_known_answer_vectors() {
        // Reference values from an independent Lamping–Veach implementation
        // (the same upstream formulation): (key, [buckets 1,2,3,5,10]).
        let vectors: &[(u64, [u32; 5])] = &[
            (0, [0, 0, 0, 0, 0]),
            (1, [0, 0, 0, 0, 6]),
            (2, [0, 0, 0, 3, 6]),
            (12345, [0, 1, 1, 1, 1]),
            (fnv1a64(b"example.com"), [0, 0, 2, 3, 6]),
        ];
        for (key, expected) in vectors {
            for (i, buckets) in [1usize, 2, 3, 5, 10].iter().enumerate() {
                assert_eq!(
                    jump_hash(*key, *buckets),
                    expected[i],
                    "jump_hash({key}, {buckets})"
                );
            }
        }
    }

    #[test]
    fn get_key_host_ip_literal_passthrough() {
        // mihomo getKey: an IP-literal host is the key verbatim.
        assert_eq!(get_key(&meta_dst_host("203.0.113.7")), "203.0.113.7");
        assert_eq!(get_key(&meta_dst_host("2001:db8::1")), "2001:db8::1");
    }

    #[test]
    fn get_key_domain_reduces_to_etld_plus_one() {
        // All hosts under one registrable domain share a member.
        #[cfg(feature = "public-suffix")]
        assert_eq!(
            get_key(&meta_dst_host("a.b.example.co.uk")),
            "example.co.uk"
        );
        assert_eq!(get_key(&meta_dst_host("cdn1.example.com")), "example.com");
        // Uppercase folds to the lowercase eTLD+1 — our deliberate
        // improvement over Go's case-sensitive lookup (see get_key).
        assert_eq!(get_key(&meta_dst_host("WWW.Example.COM")), "example.com");
    }

    #[test]
    fn get_key_falls_back_to_dst_ip_then_empty() {
        // A host with no eTLD+1 → dst_ip: a public suffix under psl, a
        // single label either way.
        #[cfg(feature = "public-suffix")]
        let mut m = meta_dst_host("co.uk");
        #[cfg(not(feature = "public-suffix"))]
        let mut m = meta_dst_host("localhost");
        m.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
        assert_eq!(get_key(&m), "198.51.100.2");
        // No host → dst_ip; neither → "" (deterministic, not random).
        let ip_only = Metadata {
            dst_ip: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ..Default::default()
        };
        assert_eq!(get_key(&ip_only), "::1");
        assert_eq!(get_key(&Metadata::default()), "");
    }

    #[test]
    fn get_key_edge_cases() {
        // Trailing-dot FQDN reduces like its non-FQDN form (psl trims it).
        assert_eq!(get_key(&meta_dst_host("www.example.com.")), "example.com");
        // Unknown TLD → psl wildcard: the full host is the eTLD+1, matching
        // Go's EffectiveTLDPlusOne on `foo.local`/`foo.internal`.
        assert_eq!(get_key(&meta_dst_host("foo.local")), "foo.local");
        assert_eq!(get_key(&meta_dst_host("a.foo.internal")), "foo.internal");
        // A host still carrying a port is not a domain — upstream's helper
        // fails and falls back to DstIP; pin that parity.
        let mut m = meta_dst_host("example.com:443");
        m.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        assert_eq!(get_key(&m), "203.0.113.9");
    }

    /// Without the public-suffix list the key is the last two labels.
    #[cfg(not(feature = "public-suffix"))]
    #[test]
    fn get_key_without_psl_uses_last_two_labels() {
        assert_eq!(get_key(&meta_dst_host("a.b.example.co.uk")), "co.uk");
        assert_eq!(get_key(&meta_dst_host("example.com")), "example.com");
        assert_eq!(get_key(&meta_dst_host("www.example.com.")), "example.com");
        for host in ["localhost", "localhost.", ".com", "com."] {
            let mut m = meta_dst_host(host);
            m.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)));
            assert_eq!(get_key(&m), "198.51.100.3", "{host}");
        }
    }

    // ─── A. Round-robin strategy ──────────────────────────────────────────────

    #[test]
    fn round_robin_cycles_through_alive_proxies() {
        // upstream: adapter/outbound/loadbalance.go::RoundRobin.Addr
        // NOT random; NOT skipping index on wrap — strictly sequential.
        let a = MockProxy::new("A");
        let b = MockProxy::new("B");
        let c = MockProxy::new("C");
        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b, c];
        let group = make_rr(proxies);
        let meta = meta_no_src();

        let expected = ["A", "B", "C", "A", "B", "C", "A", "B", "C", "A"];
        for name in &expected {
            let selected = group.select(&meta).expect("should select");
            assert_eq!(selected.name(), *name, "expected {name}");
        }
    }

    #[test]
    fn round_robin_skips_dead_proxy() {
        let a = MockProxy::new("A");
        let b = MockProxy::new("B");
        let c = MockProxy::new("C");
        b.set_alive(false);
        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b, c];
        let group = make_rr(proxies);
        let meta = meta_no_src();

        // 6 calls → only A and C appear, alternating [A,C,A,C,A,C]
        for i in 0..6 {
            let selected = group.select(&meta).expect("should select");
            let expect = if i % 2 == 0 { "A" } else { "C" };
            assert_eq!(selected.name(), expect);
        }
    }

    #[test]
    fn round_robin_single_alive_always_selects_it() {
        let a = MockProxy::new("A");
        let b = MockProxy::new("B");
        let c = MockProxy::new("C");
        b.set_alive(false);
        c.set_alive(false);
        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b, c];
        let group = make_rr(proxies);
        let meta = meta_no_src();
        for _ in 0..5 {
            assert_eq!(group.select(&meta).unwrap().name(), "A");
        }
    }

    #[test]
    fn round_robin_counter_wraps_correctly() {
        // Guards against unchecked arithmetic on counter overflow.
        // 4 proxies alive; counter starts at usize::MAX - 1.
        let proxies: Vec<Arc<dyn Proxy>> = (0..4)
            .map(|i| MockProxy::new(&i.to_string()) as Arc<dyn Proxy>)
            .collect();
        let group = LoadBalanceGroup::new("wrap-test", proxies, LbStrategy::RoundRobin);
        group.counter.store(usize::MAX - 1, Ordering::Relaxed);
        let meta = meta_no_src();
        // Should not panic; indices are (usize::MAX-1)%4 and (usize::MAX)%4
        let r1 = group.select(&meta);
        let r2 = group.select(&meta);
        assert!(r1.is_some());
        assert!(r2.is_some());
    }

    #[test]
    fn round_robin_handles_alive_set_flap() {
        // Alive-set is rebuilt on every select() — modulo is on current alive count.
        // NOT out-of-bounds panic. NOT stale-index access. ADR-0002 acceptance criterion #11.
        let a = MockProxy::new("A");
        let b = MockProxy::new("B");
        let c = MockProxy::new("C");
        let proxies: Vec<Arc<dyn Proxy>> = vec![a, Arc::clone(&b) as Arc<dyn Proxy>, c];
        let group = make_rr(proxies);
        let meta = meta_no_src();

        let r1 = group.select(&meta);
        assert!(r1.is_some());

        b.set_alive(false);

        let r2 = group.select(&meta);
        assert!(
            r2.is_some(),
            "select after flap must not panic or return None"
        );
        assert!(r2.as_ref().unwrap().alive(), "selected proxy must be alive");
    }

    // ─── B. Consistent-hashing strategy ──────────────────────────────────────

    #[test]
    fn consistent_hashing_stable_for_same_dst() {
        // upstream: adapter/outbound/loadbalance.go::strategyConsistentHashing
        // NOT volatile — same destination key + fixed proxy list → same
        // member every time.
        let proxies: Vec<Arc<dyn Proxy>> = (0..3)
            .map(|i| MockProxy::new(&i.to_string()) as Arc<dyn Proxy>)
            .collect();
        let group = make_ch(proxies);
        let meta = meta_dst_host("example.com");

        let first = group.select(&meta).unwrap().name().to_string();
        for _ in 0..99 {
            assert_eq!(group.select(&meta).unwrap().name(), first);
        }
    }

    #[test]
    fn consistent_hashing_ignores_src_ip() {
        // The key derives from the destination (mihomo getKey) — two
        // clients reaching the same host share a member; that's the whole
        // point of consistent hashing (per-egress spread).
        let proxies: Vec<Arc<dyn Proxy>> = (0..3)
            .map(|i| MockProxy::new(&i.to_string()) as Arc<dyn Proxy>)
            .collect();
        let group = make_ch(proxies);

        let mut a = meta_dst_host("example.com");
        a.src_ip = Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        let mut b = meta_dst_host("example.com");
        b.src_ip = Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));

        assert_eq!(
            group.select(&a).unwrap().name(),
            group.select(&b).unwrap().name()
        );
    }

    #[test]
    fn consistent_hashing_spreads_across_dst_keys() {
        // Different destinations must not all collapse onto one member —
        // scan dst hosts until two land on different members.
        let proxies: Vec<Arc<dyn Proxy>> = (0..3)
            .map(|i| MockProxy::new(&i.to_string()) as Arc<dyn Proxy>)
            .collect();
        let group = make_ch(proxies);

        let mut seen = std::collections::BTreeSet::new();
        for i in 0..64u8 {
            let meta = meta_dst_host(&format!("host{i}.example{i}.com"));
            seen.insert(group.select(&meta).unwrap().name().to_string());
            if seen.len() > 1 {
                return;
            }
        }
        panic!("64 distinct dst keys all hashed to one member");
    }

    #[test]
    fn consistent_hashing_retries_past_dead_member() {
        // The member a key maps to dies → the jump-hash retry (key+1…+4)
        // or the linear fallback must land on an *alive* member.
        let a = MockProxy::new("A");
        let b = MockProxy::new("B");
        let c = MockProxy::new("C");
        let proxies: Vec<Arc<dyn Proxy>> = vec![
            Arc::clone(&a) as Arc<dyn Proxy>,
            Arc::clone(&b) as Arc<dyn Proxy>,
            Arc::clone(&c) as Arc<dyn Proxy>,
        ];
        let group = make_ch(proxies);
        let meta = meta_dst_host("example.com");

        let picked = group.select(&meta).unwrap().name().to_string();
        for p in [&a, &b, &c] {
            p.set_alive(p.name() != picked);
        }
        let selected = group
            .select(&meta)
            .expect("must still select with the mapped member dead");
        assert!(selected.alive(), "selected proxy must be alive");
    }

    #[test]
    fn consistent_hashing_dead_member_remaps_only_its_keys() {
        // Jump-hash's minimal-reshuffle property: killing a member moves
        // only the keys that mapped to it; keys on surviving members keep
        // their member (upstream relies on this for connection stability).
        let a = MockProxy::new("A");
        let b = MockProxy::new("B");
        let c = MockProxy::new("C");
        let proxies: Vec<Arc<dyn Proxy>> = vec![
            Arc::clone(&a) as Arc<dyn Proxy>,
            Arc::clone(&b) as Arc<dyn Proxy>,
            Arc::clone(&c) as Arc<dyn Proxy>,
        ];
        let group = make_ch(proxies);

        // Find two dst keys landing on different members.
        let (mut k1, mut k2) = (None, None);
        for i in 0..64u8 {
            let meta = meta_dst_host(&format!("site{i}.example{i}.net"));
            let name = group.select(&meta).unwrap().name().to_string();
            match name.as_str() {
                n if k1.is_none() => k1 = Some((meta, n.to_string())),
                n if n != k1.as_ref().unwrap().1 && k2.is_none() => {
                    k2 = Some((meta, n.to_string()));
                }
                _ => {}
            }
            if k2.is_some() {
                break;
            }
        }
        let (k1, n1) = k1.unwrap();
        let (k2, n2) = k2.unwrap();

        // Kill the member k1 maps to; k2's mapping must not move.
        for p in [&a, &b, &c] {
            if p.name() == n1 {
                p.set_alive(false);
            }
        }
        assert_ne!(group.select(&k1).unwrap().name(), n1);
        assert_eq!(group.select(&k2).unwrap().name(), n2, "k2 must not remap");
    }

    #[test]
    fn consistent_hashing_absent_dst_deterministic() {
        // No host and no dst_ip → the empty key — every such connection
        // lands on the same member. NOT random. NOT NoProxyAvailable.
        // Upstream hashes "" identically.
        let proxies: Vec<Arc<dyn Proxy>> = (0..3)
            .map(|i| MockProxy::new(&i.to_string()) as Arc<dyn Proxy>)
            .collect();
        let group = make_ch(proxies);
        let meta = meta_no_src();

        let first = group.select(&meta).unwrap().name().to_string();
        for _ in 0..9 {
            assert_eq!(group.select(&meta).unwrap().name(), first);
        }
    }

    #[test]
    fn consistent_hashing_ipv6_dst_stable() {
        // IPv6 dst literal → the canonical ip string is the key — same
        // member across calls.
        let proxies: Vec<Arc<dyn Proxy>> = (0..3)
            .map(|i| MockProxy::new(&i.to_string()) as Arc<dyn Proxy>)
            .collect();
        let group = make_ch(proxies);
        let ip6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
        let meta = Metadata {
            dst_ip: Some(ip6),
            ..Default::default()
        };

        let first = group.select(&meta).unwrap().name().to_string();
        for _ in 0..9 {
            assert_eq!(group.select(&meta).unwrap().name(), first);
        }
    }

    // ─── C. All-dead and zero-proxy error paths ───────────────────────────────

    #[test]
    fn all_proxies_dead_round_robin_returns_no_proxy_available() {
        // upstream Go: returns the round-robin slot (a dead proxy). NOT here.
        // ADR-0002 Class A.
        let a = MockProxy::new("A");
        let b = MockProxy::new("B");
        a.set_alive(false);
        b.set_alive(false);
        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b];
        let group = make_rr(proxies);
        assert!(group.select(&meta_no_src()).is_none());
    }

    #[test]
    fn all_proxies_dead_consistent_hashing_returns_no_proxy_available() {
        // upstream Go panics with index out of bounds. NOT here — ADR-0002 Class A.
        let a = MockProxy::new("A");
        let b = MockProxy::new("B");
        a.set_alive(false);
        b.set_alive(false);
        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b];
        let group = make_ch(proxies);
        assert!(group.select(&meta_dst_host("example.com")).is_none());
    }

    #[test]
    fn empty_proxy_list_returns_no_proxy_available() {
        // Guards against proxies[0] or unwrap() on empty vec at construction.
        let group = make_rr(vec![]);
        assert!(group.select(&meta_no_src()).is_none());
    }

    // ─── E. UDP support ───────────────────────────────────────────────────────

    #[test]
    fn support_udp_reflects_membership() {
        // support_udp() is `any()` over members: true when at least one member
        // supports UDP, false when none do.
        type Case = (&'static str, Vec<Arc<dyn Proxy>>, bool);
        let cases: Vec<Case> = vec![
            (
                "one of three members supports UDP",
                vec![
                    MockProxy::new_udp("A"),
                    MockProxy::new("B"),
                    MockProxy::new("C"),
                ],
                true,
            ),
            (
                "no member supports UDP",
                vec![MockProxy::new("A"), MockProxy::new("B")],
                false,
            ),
        ];

        let mut failures = Vec::new();
        for (label, proxies, expected) in cases {
            let got = make_rr(proxies).support_udp();
            if got != expected {
                failures.push(format!(
                    "{label}: expected support_udp() == {expected}, got {got}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("; "));
    }

    /// Issue #969: a load-balance member set holding a
    /// `dialer-proxy`-chained, UDP-incapable member must answer the pair
    /// the match probe reads — `support_udp() == false` and
    /// `is_dialer_proxy_non_transparent() == true` — so the scan stops on
    /// the matched rule instead of sliding to a later target. The verdict
    /// mirrors `support_udp`'s member-set resolution (`any_member` over
    /// the alive-for-test-url candidates): whichever member the
    /// destination key hashes onto, the chained member sat in the pick's
    /// candidate space, so the chain the config pinned must not be
    /// silently bypassed.
    #[test]
    fn load_balance_dst_keyed_chained_udp_incapable_fails_closed() {
        let chained_inner = MockProxy::new_udp_unsupported("chained", AdapterType::Snell);
        let chained_inner_ref = Arc::clone(&chained_inner);
        let chained: Arc<dyn Proxy> = Arc::new(crate::DialerProxyAdapter::new(
            chained_inner,
            crate::dialer::DialerTarget::new(
                "never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ));
        // A plain `udp: false` sibling — unchained, equally UDP-incapable.
        let plain = MockProxy::new("plain");
        let group = make_ch(vec![chained, plain]);

        // The chained member fails UDP eligibility on its own, so the
        // dst-keyed pick space is empty whichever member the key lands on
        // — the probe reaches the marker check.
        let meta = meta_dst_host("example.com");
        assert!(group.select_udp(&meta).is_none());
        assert!(!group.support_udp());
        assert!(
            group.is_dialer_proxy_non_transparent(),
            "a live chained member in the pick's candidate space fails the group closed"
        );

        // A dead chained member is out of the candidate space — the
        // verdict follows `eligible`'s liveness filter too.
        chained_inner_ref.set_alive(false);
        assert!(
            !group.is_dialer_proxy_non_transparent(),
            "a dead chained member cannot be bypassed — the slide stands"
        );

        // The unchained contrast: plain `udp: false` members answer
        // `false` — mihomo's `continue` is preserved.
        let plain_only = make_ch(vec![MockProxy::new("a"), MockProxy::new("b")]);
        assert!(!plain_only.support_udp());
        assert!(!plain_only.is_dialer_proxy_non_transparent());
    }

    #[tokio::test]
    async fn dial_udp_filters_to_udp_capable_alive_proxies() {
        // A: UDP+alive, B: no-UDP+alive, C: UDP+dead
        // dial_udp() must select only A.
        let a = MockProxy::new_udp("A");
        let b = MockProxy::new("B"); // no UDP
        let c = MockProxy::new_udp("C");
        c.set_alive(false);
        let a_ref = Arc::clone(&a);
        let b_ref = Arc::clone(&b);
        let c_ref = Arc::clone(&c);
        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b, c];
        let group = make_rr(proxies);
        // dial_udp returns error from MockProxy but that's OK — we care about which was tried
        let _ = group.dial_udp(&meta_no_src()).await;
        assert_eq!(a_ref.dials(), 1, "A (UDP+alive) must be tried");
        assert_eq!(b_ref.dials(), 0, "B (no UDP) must not be tried");
        assert_eq!(c_ref.dials(), 0, "C (dead) must not be tried");
    }

    /// DNS-via-proxy housekeeping traffic gets its own destination-keyed
    /// selection. It must neither reuse nor overwrite the payload
    /// association's pinned consistent-hashing member while that
    /// association's name→literal retry lease is active.
    #[tokio::test]
    async fn dns_udp_pick_uses_an_independent_consistent_hash() {
        let a = MockProxy::new_udp("A");
        let b = MockProxy::new_udp("B");
        let a_ref = Arc::clone(&a);
        let b_ref = Arc::clone(&b);
        let group = make_ch(vec![
            Arc::clone(&a) as Arc<dyn Proxy>,
            Arc::clone(&b) as Arc<dyn Proxy>,
        ]);
        let metas: Vec<Metadata> = (0..64u8)
            .map(|i| {
                let mut meta = meta_dst_host(&format!("site{i}.example{i}.net"));
                meta.network = Network::Udp;
                meta
            })
            .collect();
        let payload = metas[0].clone();
        let payload_member = group.select_udp(&payload).unwrap().name().to_string();
        let dns = metas[1..]
            .iter()
            .find(|meta| group.select_udp(meta).unwrap().name() != payload_member)
            .expect("64 destination keys must not all hash to one member")
            .clone();

        let mut lease = crate::group::UdpSelectionLease::default();
        lease
            .dial(async {
                let _ = group.dial_udp(&payload).await;
                meow_common::socket_protect::dns_via_proxy_dial_scope(async {
                    let _ =
                        crate::group::inherit_or_scope_udp_front_lease(group.dial_udp(&dns)).await;
                })
                .await;
                // The "nor overwrite" half: a second payload dial under the
                // same lease must still replay the payload member. Had the
                // DNS-scoped pick written into the payload lease, this dial
                // would replay the DNS member instead.
                let _ = group.dial_udp(&payload).await;
            })
            .await;

        let (payload_dials, dns_dials) = if payload_member == "A" {
            (a_ref.dials(), b_ref.dials())
        } else {
            (b_ref.dials(), a_ref.dials())
        };
        assert_eq!(
            (payload_dials, dns_dials),
            (2, 1),
            "payload member {payload_member}: DNS must hash independently, and the \
             payload lease must still replay the payload member after it"
        );
    }

    #[tokio::test]
    async fn dial_udp_all_udp_proxies_dead_returns_error() {
        // UDP member dead + TCP-only member alive → NotSupported: an
        // availability-empty UDP pick is a *capability* refusal (upstream
        // ErrNotSupport), exempt from dead-marking — a chained inner node
        // must not eat the front's UDP-eligibility miss.
        let a = MockProxy::new_udp("A");
        let b = MockProxy::new("B"); // no UDP, alive
        let b_ref = Arc::clone(&b);
        a.set_alive(false);
        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b];
        let group = make_rr(proxies);
        let result = group.dial_udp(&meta_no_src()).await;
        assert!(
            matches!(result, Err(MeowError::NotSupported(_))),
            "expected NotSupported, got: {:?}",
            result.err()
        );

        // Every member dead → NoProxyAvailable (real availability failure).
        b_ref.set_alive(false);
        let result = group.dial_udp(&meta_no_src()).await;
        assert!(
            matches!(result, Err(MeowError::NoProxyAvailable)),
            "expected NoProxyAvailable, got: {:?}",
            result.err()
        );
    }

    // ─── G. AdapterType and ProxyAdapter trait methods ────────────────────────

    #[test]
    fn adapter_type_is_load_balance() {
        let group = make_rr(vec![MockProxy::new("X")]);
        assert_eq!(group.adapter_type(), AdapterType::LoadBalance);
    }

    #[test]
    fn adapter_type_serialises_to_load_balance() {
        let json = serde_json::to_string(&AdapterType::LoadBalance).unwrap();
        assert_eq!(json, r#""LoadBalance""#);
    }

    #[test]
    fn group_name_returns_config_name() {
        let group = make_rr(vec![MockProxy::new("X")]);
        assert_eq!(group.name(), "test-lb");
    }

    #[test]
    fn group_addr_returns_empty() {
        let group = make_rr(vec![MockProxy::new("X")]);
        assert_eq!(group.addr(), "");
    }

    // ─── H. Lazy health-check / usage tracking ────────────────────────────────

    #[tokio::test]
    async fn dial_records_group_use_for_lazy_probe() {
        // #485: a lazy load-balance group is only probed after a dial bumps the
        // usage generation (health_check.rs::should_probe). Mirrors
        // fallback.rs::dial_tcp_routes_through_first_alive.
        let group = make_rr(vec![MockProxy::new("A")]);
        assert_eq!(group.usage_generation(), 0, "unused group has no use");
        let _ = group.dial_tcp(&meta_no_src()).await;
        assert_eq!(group.usage_generation(), 1, "dial records group use");
    }

    #[tokio::test]
    async fn health_probe_dials_do_not_count_as_use() {
        // Sweep probes dial members with `ConnType::Tunnel`; if that bumped the
        // usage generation a lazy group would keep itself awake forever.
        // Mirrors fallback.rs::health_probe_dials_do_not_count_as_use.
        let group = make_rr(vec![MockProxy::new("A")]);
        let probe_meta = Metadata {
            conn_type: ConnType::Tunnel,
            ..meta_no_src()
        };
        let _ = group.dial_tcp(&probe_meta).await;
        assert_eq!(
            group.usage_generation(),
            0,
            "probe dials must not mark the group as used"
        );
        // #555: housekeeping traffic marked `internal` (provider/geodata
        // fetches, DNS-via-proxy, dialer-proxy-chained probes) is skipped
        // the same way — both disjuncts of `is_internal()` are covered.
        let internal_meta = Metadata {
            internal: true,
            ..meta_no_src()
        };
        let _ = group.dial_tcp(&internal_meta).await;
        assert_eq!(
            group.usage_generation(),
            0,
            "internal dials must not mark the group as used"
        );
        let _ = group.dial_tcp(&meta_no_src()).await;
        assert_eq!(group.usage_generation(), 1, "real traffic still marks use");
    }

    // ─── I. Provider slots (issue #533 item 3) ──────────────────────────────

    fn slot_of(proxies: Vec<Arc<dyn Proxy>>) -> ProviderSlot {
        Arc::new(parking_lot::RwLock::new(proxies))
    }

    #[test]
    fn round_robin_cycles_statics_then_slot_members() {
        // One static + a two-member provider slot: the pick space is the
        // concatenation in canonical order (statics first, slot members after).
        let slot = slot_of(vec![MockProxy::new("P1"), MockProxy::new("P2")]);
        let group = LoadBalanceGroup::new_with_providers(
            "lb",
            vec![MockProxy::new("A")],
            LbStrategy::RoundRobin,
            vec![slot],
        );
        let meta = meta_no_src();
        let got: Vec<String> = (0..6)
            .map(|_| group.select(&meta).unwrap().name().to_string())
            .collect();
        assert_eq!(got, ["A", "P1", "P2", "A", "P1", "P2"]);
    }

    #[test]
    fn provider_slot_refresh_is_seen_on_next_select() {
        // The slot is a live RwLock<Vec>: swapping its contents must change
        // both `members()` and the pick space without rebuilding the group.
        let slot = slot_of(vec![MockProxy::new("P1")]);
        let group = LoadBalanceGroup::new_with_providers(
            "lb",
            vec![],
            LbStrategy::RoundRobin,
            vec![Arc::clone(&slot)],
        );
        let meta = meta_no_src();
        assert_eq!(group.members().unwrap(), ["P1"]);
        assert_eq!(group.select(&meta).unwrap().name(), "P1");

        *slot.write() = vec![MockProxy::new("P9")];
        assert_eq!(group.members().unwrap(), ["P9"]);
        assert_eq!(group.select(&meta).unwrap().name(), "P9");
    }

    #[test]
    fn dead_slot_member_is_skipped() {
        let dead = MockProxy::new("PD");
        dead.set_alive(false);
        let slot = slot_of(vec![dead, MockProxy::new("P1")]);
        let group = LoadBalanceGroup::new_with_providers(
            "lb",
            vec![MockProxy::new("A")],
            LbStrategy::RoundRobin,
            vec![slot],
        );
        let meta = meta_no_src();
        // Assert the full cycle, not just "PD is never picked" — a pick
        // space that ignored slots entirely would also satisfy that.
        let got: Vec<String> = (0..4)
            .map(|_| group.select(&meta).unwrap().name().to_string())
            .collect();
        assert_eq!(got, ["A", "P1", "A", "P1"]);
    }

    #[test]
    fn consistent_hashing_stable_across_slots() {
        // Same dst key must keep landing on the same member whether the
        // member set is static or slot-sourced. Find a dst whose hash lands
        // on a slot member first — otherwise a statics-only pick space
        // would satisfy the stability assertion vacuously.
        let slot = slot_of(vec![MockProxy::new("P1"), MockProxy::new("P2")]);
        let group = LoadBalanceGroup::new_with_providers(
            "lb",
            vec![MockProxy::new("A")],
            LbStrategy::ConsistentHashing,
            vec![slot],
        );
        let (meta, first) = (0..=255u8)
            .map(|i| meta_dst_host(&format!("host{i}.dst{i}.xyz")))
            .find_map(|m| {
                let name = group.select(&m).unwrap().name().to_string();
                (name != "A").then_some((m, name))
            })
            .expect("some dst key must hash onto a slot member");
        for _ in 0..9 {
            assert_eq!(group.select(&meta).unwrap().name(), first);
        }
    }

    #[test]
    fn members_and_support_udp_include_slots() {
        let slot = slot_of(vec![MockProxy::new_udp("PU")]);
        let group = LoadBalanceGroup::new_with_providers(
            "lb",
            vec![MockProxy::new("A")],
            LbStrategy::RoundRobin,
            vec![slot],
        );
        assert_eq!(group.members().unwrap(), ["A", "PU"]);
        assert!(group.support_udp(), "slot member's UDP support counts");
    }

    #[test]
    fn select_udp_picks_udp_capable_slot_member() {
        let slot = slot_of(vec![MockProxy::new_udp("PU"), MockProxy::new("PN")]);
        let group =
            LoadBalanceGroup::new_with_providers("lb", vec![], LbStrategy::RoundRobin, vec![slot]);
        let meta = meta_no_src();
        for _ in 0..4 {
            assert_eq!(group.select_udp(&meta).unwrap().name(), "PU");
        }
    }

    #[tokio::test]
    async fn dial_udp_reaches_udp_capable_slot_member() {
        // End-to-end through `ProxyAdapter::dial_udp` — not just `select_udp`.
        let pu = MockProxy::new_udp("PU");
        let pn = MockProxy::new("PN");
        let pu_ref = Arc::clone(&pu);
        let pn_ref = Arc::clone(&pn);
        let slot = slot_of(vec![pu, pn]);
        let group =
            LoadBalanceGroup::new_with_providers("lb", vec![], LbStrategy::RoundRobin, vec![slot]);
        for _ in 0..3 {
            let _ = group.dial_udp(&meta_no_src()).await;
        }
        assert_eq!(
            pu_ref.dials(),
            3,
            "every UDP dial reaches the capable member"
        );
        assert_eq!(pn_ref.dials(), 0, "non-UDP member is never tried");
    }

    #[tokio::test]
    async fn repeated_dial_failures_mark_slot_member_dead() {
        // The group sweep probes provider members via `member_proxies()`
        // (issue #543); mihomo's onDialFailed escalation —
        // DialAttempt/DialFailureTracker — is the additional between-sweeps
        // signal that dead-marks a failing member faster than `interval`.
        // Mirrors urltest's `repeated_dial_failures_mark_member_dead`.
        let failing = MockProxy::new_failing("P1", AdapterType::Shadowsocks, "dial timed out");
        let slot = slot_of(vec![Arc::clone(&failing) as Arc<dyn Proxy>]);
        let group = LoadBalanceGroup::new_with_providers(
            "lb",
            vec![MockProxy::new("A")],
            LbStrategy::RoundRobin,
            vec![slot],
        );
        // Round-robin alternates A,P1,A,P1… — only P1's failures count (A is
        // a Direct adapter, exempt). The 5th P1 failure (dial #10) kills it.
        for i in 1..10 {
            let _ = group.dial_tcp(&meta_no_src()).await;
            assert!(
                failing.alive(),
                "failure {i} below the escalation threshold"
            );
        }
        let _ = group.dial_tcp(&meta_no_src()).await;
        assert!(!failing.alive(), "five failures mark the slot member dead");
        let _ = group.dial_tcp(&meta_no_src()).await;
        assert_eq!(
            failing.dials(),
            5,
            "the dead member no longer receives dials"
        );
    }

    #[tokio::test]
    async fn connection_refused_marks_slot_member_dead_immediately() {
        // mihomo escalates "connection refused" without a streak.
        let failing = MockProxy::new_failing("P1", AdapterType::Shadowsocks, "connection refused");
        let slot = slot_of(vec![Arc::clone(&failing) as Arc<dyn Proxy>]);
        let group = LoadBalanceGroup::new_with_providers(
            "lb",
            vec![MockProxy::new("A")],
            LbStrategy::RoundRobin,
            vec![slot],
        );
        let _ = group.dial_tcp(&meta_no_src()).await; // A
        let _ = group.dial_tcp(&meta_no_src()).await; // P1 — refused
        assert!(!failing.alive(), "refused escalates on the first failure");
    }

    /// `dial_udp` runs the same `DialAttempt` escalation as `dial_tcp` —
    /// a UDP-capable member that keeps failing must dead-mark exactly like
    /// the TCP path, otherwise dead UDP members stay in `select_udp`'s
    /// pick space forever between sweeps.
    #[tokio::test]
    async fn repeated_udp_dial_failures_mark_slot_member_dead() {
        let failing = MockProxy::new_failing_udp("P1", AdapterType::Shadowsocks, "dial timed out");
        let slot = slot_of(vec![Arc::clone(&failing) as Arc<dyn Proxy>]);
        let group =
            LoadBalanceGroup::new_with_providers("lb", vec![], LbStrategy::RoundRobin, vec![slot]);
        for i in 1..5 {
            let _ = group.dial_udp(&meta_no_src()).await;
            assert!(
                failing.alive(),
                "UDP failure {i} below the escalation threshold"
            );
        }
        let _ = group.dial_udp(&meta_no_src()).await;
        assert!(
            !failing.alive(),
            "five UDP failures mark the slot member dead"
        );
        let _ = group.dial_udp(&meta_no_src()).await;
        assert_eq!(
            failing.dials(),
            5,
            "the dead member leaves the UDP pick space"
        );
    }

    /// `member_proxies()` must cover provider-slot members (issue #543
    /// item 1) and list them in `members()` order — the health sweep
    /// and the group-delay endpoint resolve through it, not the route map.
    #[test]
    fn member_proxies_include_provider_slots_in_member_names_order() {
        let slot = slot_of(vec![
            MockProxy::new("p1") as Arc<dyn Proxy>,
            MockProxy::new("p2") as Arc<dyn Proxy>,
        ]);
        let group = LoadBalanceGroup::new_with_providers(
            "lb",
            vec![MockProxy::new("a"), MockProxy::new("b")],
            LbStrategy::RoundRobin,
            vec![slot],
        );
        let names: Vec<String> = group
            .member_proxies()
            .expect("groups expose members")
            .iter()
            .map(|p| p.name().to_string())
            .collect();
        assert_eq!(names, group.members().unwrap());
        assert_eq!(names, vec!["a", "b", "p1", "p2"]);
    }

    #[test]
    fn slot_members_feed_alive_for_url_current_and_delay() {
        // All statics dead, one alive slot member: group liveness, current
        // pick, and delay reporting must see the provider member.
        let member = MockProxy::new("P1");
        member.set_delay(50);
        let slot = slot_of(vec![member]);
        let dead = MockProxy::new("A");
        dead.set_alive(false);
        let group = LoadBalanceGroup::new_with_providers(
            "lb",
            vec![dead],
            LbStrategy::RoundRobin,
            vec![slot],
        );
        assert!(group.alive());
        assert!(group.alive_for_url("https://x"));
        assert_eq!(group.current().as_deref(), Some("P1"));
        assert_eq!(group.last_delay(), 50);
        assert_eq!(group.last_delay_for_url("https://x"), 50);
        assert_eq!(
            group.delay_history().len(),
            1,
            "delay history comes from the alive slot member"
        );
    }

    #[test]
    fn consistent_hashing_picks_alive_after_slot_member_death() {
        // A slot member dying mid-run must not strand the hash: the pick
        // space shrinks and the same dst key lands on an *alive* member.
        let a = MockProxy::new("P1");
        let b = MockProxy::new("P2");
        let a_ref = Arc::clone(&a);
        let b_ref = Arc::clone(&b);
        let slot = slot_of(vec![a, b]);
        let group = LoadBalanceGroup::new_with_providers(
            "lb",
            vec![],
            LbStrategy::ConsistentHashing,
            vec![slot],
        );
        let meta = meta_dst_host("stable.example.org");
        let _ = group.select(&meta);
        a_ref.set_alive(false);
        b_ref.set_alive(false);
        assert!(
            group.select(&meta).is_none(),
            "all dead → None, not a dead pick"
        );
        b_ref.set_alive(true);
        for _ in 0..3 {
            assert_eq!(group.select(&meta).unwrap().name(), "P2");
        }
    }

    /// Issue #533: match-time probing calls `unwrap_proxy(meta, false)` —
    /// upstream's `Unwrap(metadata, touch=false)` peek. Round-robin must
    /// not advance the counter, and the peeked member must equal the next
    /// real pick while the alive set is stable.
    #[test]
    fn unwrap_peek_does_not_advance_round_robin() {
        let group = LoadBalanceGroup::new(
            "lb",
            vec![
                MockProxy::new("A"),
                MockProxy::new("B"),
                MockProxy::new("C"),
            ],
            LbStrategy::RoundRobin,
        );
        let meta = Metadata::default();
        let peeked = group.unwrap_proxy(&meta, false).unwrap();
        let peeked_again = group.unwrap_proxy(&meta, false).unwrap();
        assert!(
            Arc::ptr_eq(&peeked, &peeked_again),
            "repeated peeks must not rotate"
        );
        let picked = group.select(&meta).unwrap();
        assert!(
            Arc::ptr_eq(&peeked, &picked),
            "peek must show the member the next pick would take"
        );
        // The real pick committed the counter — the next peek sees the
        // following member.
        let next_peek = group.unwrap_proxy(&meta, false).unwrap();
        assert!(
            !Arc::ptr_eq(&peeked, &next_peek),
            "after a committed pick the peek must move on"
        );
    }
    /// Issue #681: escalation/probe writes land on the group's own health
    /// bit — it must be observable next to any-member delegation.
    #[test]
    fn own_health_bit_makes_dead_marks_observable() {
        let g = LoadBalanceGroup::new("lb", vec![MockProxy::new("a")], LbStrategy::RoundRobin);
        assert!(g.alive());
        g.health().set_alive(false);
        assert!(!g.alive() && !g.alive_for_url("https://x"));
        g.health().record_delay(50);
        assert!(g.alive());
    }

    #[derive(Clone)]
    enum MockDialBehavior {
        Ok,
        Fail(fn() -> MeowError),
        Hang,
    }

    struct PolicyMockProxy {
        name: String,
        node: meow_common::adapter::AppRouteNode,
        health: ProxyHealth,
        udp: bool,
        probe_status: std::sync::Mutex<Option<u16>>,
        dial_behavior: std::sync::Mutex<MockDialBehavior>,
        dials: AtomicUsize,
        probes: AtomicUsize,
    }

    impl PolicyMockProxy {
        fn new(name: &str, source: &str, digest_seed: u8, udp: bool) -> Arc<Self> {
            Arc::new(Self {
                name: name.to_string(),
                node: meow_common::adapter::AppRouteNode::new(Some(source), [digest_seed; 32])
                    .with_source_metadata(Some(source), Some(&format!("Label {source}"))),
                health: ProxyHealth::new(),
                udp,
                probe_status: std::sync::Mutex::new(Some(204)),
                dial_behavior: std::sync::Mutex::new(MockDialBehavior::Ok),
                dials: AtomicUsize::new(0),
                probes: AtomicUsize::new(0),
            })
        }

        fn set_probe_status(&self, status: Option<u16>) {
            *self.probe_status.lock().unwrap() = status;
        }

        fn set_dial_behavior(&self, behavior: MockDialBehavior) {
            *self.dial_behavior.lock().unwrap() = behavior;
        }

        fn dial_count(&self) -> usize {
            self.dials.load(Ordering::Relaxed)
        }

        fn probe_count(&self) -> usize {
            self.probes.load(Ordering::Relaxed)
        }
    }

    #[async_trait]
    impl ProxyAdapter for PolicyMockProxy {
        fn name(&self) -> &str {
            &self.name
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Shadowsocks
        }
        fn addr(&self) -> &str {
            "127.0.0.1:443"
        }
        fn support_udp(&self) -> bool {
            self.udp
        }
        async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
            if metadata.conn_type == meow_common::ConnType::Tunnel {
                self.probes.fetch_add(1, Ordering::Relaxed);
                let status = *self.probe_status.lock().unwrap();
                let Some(code) = status else {
                    return Err(MeowError::Io(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "probe refused",
                    )));
                };
                let (client, mut server) = tokio::io::duplex(512);
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 256];
                    let _ = server.read(&mut buf).await;
                    let resp = format!("HTTP/1.1 {code} Test\r\nContent-Length: 0\r\n\r\n");
                    let _ = server.write_all(resp.as_bytes()).await;
                    let _ = server.shutdown().await;
                });
                return Ok(Box::new(crate::group::test_support::DuplexConn(client)));
            }

            self.dials.fetch_add(1, Ordering::Relaxed);
            let behavior = self.dial_behavior.lock().unwrap().clone();
            match behavior {
                MockDialBehavior::Ok => {
                    let (client, _server) = tokio::io::duplex(256);
                    Ok(Box::new(crate::group::test_support::DuplexConn(client)))
                }
                MockDialBehavior::Fail(make_err) => Err(make_err()),
                MockDialBehavior::Hang => std::future::pending().await,
            }
        }
        async fn dial_udp(&self, _m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
            self.dials.fetch_add(1, Ordering::Relaxed);
            let behavior = self.dial_behavior.lock().unwrap().clone();
            match behavior {
                MockDialBehavior::Ok => Err(MeowError::Proxy("mock udp ok-marker".into())),
                MockDialBehavior::Fail(make_err) => Err(make_err()),
                MockDialBehavior::Hang => std::future::pending().await,
            }
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl Proxy for PolicyMockProxy {
        fn alive(&self) -> bool {
            self.health.alive()
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            self.health.alive()
        }
        fn last_delay(&self) -> u16 {
            self.health.last_delay()
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            self.health.last_delay()
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            self.health.delay_history()
        }
        fn app_route_node(&self) -> Option<&meow_common::adapter::AppRouteNode> {
            Some(&self.node)
        }
    }

    fn policy_group(
        name: &str,
        strategy: LbStrategy,
        slots: Vec<ProviderSlot>,
        policy: LbHealthPolicy,
    ) -> LoadBalanceGroup {
        LoadBalanceGroup::new_with_providers(name, vec![], strategy, slots)
            .with_test_url("http://probe.test/204".to_string())
            .with_expected_status("204".to_string())
            .with_probe_timing(30, 1000, true)
            .with_health_policy(policy)
    }

    #[test]
    fn random_strategy_picks_across_eligible_members() {
        let a = MockProxy::new("A");
        let b = MockProxy::new("B");
        let c = MockProxy::new("C");
        c.set_alive(false);
        let group = LoadBalanceGroup::new("rand", vec![a, b, c], LbStrategy::Random);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let pick = group.select(&Metadata::default()).unwrap();
            assert_ne!(pick.name(), "C", "dead member must never be picked");
            seen.insert(pick.name().to_string());
        }
        assert_eq!(
            seen.len(),
            2,
            "random must distribute across both alive members"
        );
    }

    #[tokio::test]
    async fn health_policy_initial_probing_blocks_until_first_probe_passes() {
        let a = PolicyMockProxy::new("HK-01", "sub-a", 1, false);
        let b = PolicyMockProxy::new("HK-02", "sub-b", 2, false);
        b.set_probe_status(Some(500));
        let group = policy_group(
            "lb-init",
            LbStrategy::RoundRobin,
            vec![
                slot_of(vec![Arc::clone(&a) as Arc<dyn Proxy>]),
                slot_of(vec![Arc::clone(&b) as Arc<dyn Proxy>]),
            ],
            LbHealthPolicy::default(),
        );

        let snap_before = group.health_snapshot();
        assert_eq!(snap_before.group_status, GroupHealthStatus::Probing);
        assert_eq!(snap_before.probing_count, 2);
        assert!(group.select(&Metadata::default()).is_none());

        group.probe_pending_initial(Duration::from_secs(1)).await;
        let snap_after = group.health_snapshot();
        assert_eq!(snap_after.group_status, GroupHealthStatus::Available);
        assert_eq!(snap_after.healthy_count, 1);
        assert_eq!(snap_after.probing_count, 1);
        assert_eq!(group.select(&Metadata::default()).unwrap().name(), "HK-01");
    }

    #[tokio::test]
    async fn health_policy_two_consecutive_failures_evict_and_two_successes_recover() {
        let a = PolicyMockProxy::new("HK-01", "sub-a", 1, false);
        let group = policy_group(
            "lb-thresh",
            LbStrategy::RoundRobin,
            vec![slot_of(vec![Arc::clone(&a) as Arc<dyn Proxy>])],
            LbHealthPolicy {
                confirm_delay: Duration::from_millis(5),
                ..LbHealthPolicy::default()
            },
        );
        group.probe_pending_initial(Duration::from_secs(1)).await;
        assert_eq!(group.health_snapshot().healthy_count, 1);

        // 1st failure: stays healthy and schedules confirmation probe.
        a.set_probe_status(Some(500));
        let (_, _, next_confirm) = group
            .run_periodic_health_sweep(Duration::from_secs(1))
            .await;
        assert!(next_confirm.is_some());
        let s1 = group.health_snapshot();
        assert_eq!(s1.members[0].status, MemberProbeStatus::Healthy);
        assert_eq!(s1.members[0].consecutive_failures, 1);

        // Wait confirm delay and run 2nd failure -> evicted.
        tokio::time::sleep(Duration::from_millis(10)).await;
        group.run_due_retests(Duration::from_secs(1), true).await;
        let s2 = group.health_snapshot();
        assert_eq!(s2.members[0].status, MemberProbeStatus::Evicted);
        assert_eq!(s2.group_status, GroupHealthStatus::NoHealthyNodes);
        assert!(group.select(&Metadata::default()).is_none());

        // 1st recovery probe: still evicted (recovery_threshold = 2).
        a.set_probe_status(Some(204));
        group
            .run_periodic_health_sweep(Duration::from_secs(1))
            .await;
        let s3 = group.health_snapshot();
        assert_eq!(s3.members[0].status, MemberProbeStatus::Evicted);
        assert_eq!(s3.members[0].consecutive_successes, 1);

        // 2nd recovery probe: transitions back to Healthy.
        group
            .run_periodic_health_sweep(Duration::from_secs(1))
            .await;
        let s4 = group.health_snapshot();
        assert_eq!(s4.members[0].status, MemberProbeStatus::Healthy);
        assert_eq!(s4.members[0].consecutive_successes, 2);
        assert!(group.select(&Metadata::default()).is_some());
    }

    #[tokio::test]
    async fn health_policy_same_name_across_sources_isolated_and_failover() {
        let a = PolicyMockProxy::new("香港 01", "sub-a", 1, false);
        let b = PolicyMockProxy::new("香港 01", "sub-b", 2, false);
        a.set_dial_behavior(MockDialBehavior::Fail(|| {
            MeowError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "connection refused",
            ))
        }));
        let group = policy_group(
            "lb-dup",
            LbStrategy::RoundRobin,
            vec![
                slot_of(vec![Arc::clone(&a) as Arc<dyn Proxy>]),
                slot_of(vec![Arc::clone(&b) as Arc<dyn Proxy>]),
            ],
            LbHealthPolicy::default(),
        );
        group.probe_pending_initial(Duration::from_secs(1)).await;
        assert_eq!(group.health_snapshot().healthy_count, 2);

        // First dial picks sub-a's 香港 01, refuses, evicts ONLY sub-a, and fails over to sub-b's 香港 01!
        let conn = group.dial_tcp(&meta_dst_host("example.com")).await;
        assert!(
            conn.is_ok(),
            "failover must succeed via sub-b same-name node"
        );
        assert_eq!(a.dial_count(), 1);
        assert_eq!(b.dial_count(), 1);

        let snap = group.health_snapshot();
        assert_eq!(snap.healthy_count, 1);
        assert_eq!(snap.evicted_count, 1);
        let sub_a = snap.members.iter().find(|m| m.source == "sub-a").unwrap();
        let sub_b = snap.members.iter().find(|m| m.source == "sub-b").unwrap();
        assert_eq!(sub_a.status, MemberProbeStatus::Evicted);
        assert_eq!(sub_b.status, MemberProbeStatus::Healthy);
        let failover = snap.last_failover.expect("failover must be recorded");
        assert!(failover.succeeded);
        assert_eq!(failover.from_source, "sub-a");
        assert_eq!(failover.to_source, "sub-b");
        assert_eq!(failover.from_name, "香港 01");
        assert_eq!(failover.to_name, "香港 01");
    }

    #[tokio::test]
    async fn health_policy_tcp_single_failover_strategies_and_exemptions() {
        for strategy in [
            LbStrategy::RoundRobin,
            LbStrategy::Random,
            LbStrategy::ConsistentHashing,
        ] {
            let a = PolicyMockProxy::new("n1", "s1", 1, false);
            let b = PolicyMockProxy::new("n2", "s2", 2, false);
            let c = PolicyMockProxy::new("n3", "s3", 3, false);
            a.set_dial_behavior(MockDialBehavior::Fail(|| {
                MeowError::Proxy("handshake failed".into())
            }));
            b.set_dial_behavior(MockDialBehavior::Fail(|| {
                MeowError::Proxy("handshake failed".into())
            }));
            c.set_dial_behavior(MockDialBehavior::Fail(|| {
                MeowError::Proxy("handshake failed".into())
            }));
            let group = policy_group(
                "lb-single-retry",
                strategy,
                vec![slot_of(vec![
                    Arc::clone(&a) as Arc<dyn Proxy>,
                    Arc::clone(&b) as Arc<dyn Proxy>,
                    Arc::clone(&c) as Arc<dyn Proxy>,
                ])],
                LbHealthPolicy::default(),
            );
            group.probe_pending_initial(Duration::from_secs(1)).await;
            let err = group.dial_tcp(&meta_dst_host("example.com")).await;
            assert!(err.is_err());
            let total_dials = a.dial_count() + b.dial_count() + c.dial_count();
            assert_eq!(
                total_dials, 2,
                "strategy {strategy:?} must attempt preferred + at most 1 failover candidate"
            );
            assert!(!group.health_snapshot().last_failover.unwrap().succeeded);
        }

        // Target rejection, capability error, local resource error must NOT failover or evict.
        for make_err in [
            (|| MeowError::Socks5ConnectFailed(0x05)) as fn() -> MeowError,
            || MeowError::NotSupported("no".into()),
            || MeowError::Io(meow_common::local_resource_limit("fd limit")),
        ] {
            let a = PolicyMockProxy::new("n1", "s1", 1, false);
            let b = PolicyMockProxy::new("n2", "s2", 2, false);
            a.set_dial_behavior(MockDialBehavior::Fail(make_err));
            let group = policy_group(
                "lb-exempt",
                LbStrategy::RoundRobin,
                vec![slot_of(vec![
                    Arc::clone(&a) as Arc<dyn Proxy>,
                    Arc::clone(&b) as Arc<dyn Proxy>,
                ])],
                LbHealthPolicy::default(),
            );
            group.probe_pending_initial(Duration::from_secs(1)).await;
            assert!(group.dial_tcp(&meta_dst_host("example.com")).await.is_err());
            assert_eq!(a.dial_count(), 1);
            assert_eq!(b.dial_count(), 0, "exempt errors must not trigger failover");
            assert_eq!(group.health_snapshot().healthy_count, 2);
            assert!(group.health_snapshot().last_failover.is_none());
        }
    }

    #[tokio::test]
    async fn health_policy_timeout_exhausting_budget_skips_failover_and_queues_retest() {
        let a = PolicyMockProxy::new("n1", "s1", 1, false);
        let b = PolicyMockProxy::new("n2", "s2", 2, false);
        a.set_dial_behavior(MockDialBehavior::Hang);
        let group = policy_group(
            "lb-budget",
            LbStrategy::RoundRobin,
            vec![slot_of(vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ])],
            LbHealthPolicy::default(),
        );
        group.probe_pending_initial(Duration::from_secs(1)).await;

        let res = meow_common::dial::with_dial_deadline(
            tokio::time::Instant::now() + Duration::from_millis(30),
            group.dial_tcp(&meta_dst_host("example.com")),
        )
        .await;
        let timed_out = match res {
            Ok(inner) => inner.is_err(),
            Err(_) => true,
        };
        assert!(timed_out, "hanging primary must exhaust dial budget");
        assert_eq!(a.dial_count(), 1);
        assert_eq!(
            b.dial_count(),
            0,
            "exhausted dial budget must not redial another candidate"
        );
        assert!(
            group.next_retest_delay().is_some(),
            "timed-out primary must have a coalesced retest queued for subsequent connections"
        );
    }

    #[tokio::test]
    async fn health_policy_udp_does_not_failover() {
        let a = PolicyMockProxy::new("u1", "s1", 1, true);
        let b = PolicyMockProxy::new("u2", "s2", 2, true);
        a.set_dial_behavior(MockDialBehavior::Fail(|| {
            MeowError::Proxy("udp fail".into())
        }));
        let group = policy_group(
            "lb-udp",
            LbStrategy::RoundRobin,
            vec![slot_of(vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ])],
            LbHealthPolicy::default(),
        );
        group.probe_pending_initial(Duration::from_secs(1)).await;
        let _ = group.dial_udp(&meta_dst_host("example.com")).await;
        assert_eq!(a.dial_count(), 1);
        assert_eq!(b.dial_count(), 0, "UDP must never failover");
    }

    #[tokio::test]
    async fn health_policy_digest_change_resets_only_changed_member() {
        let a1 = PolicyMockProxy::new("A", "sub-1", 1, false);
        let b1 = PolicyMockProxy::new("B", "sub-1", 2, false);
        let slot = slot_of(vec![
            Arc::clone(&a1) as Arc<dyn Proxy>,
            Arc::clone(&b1) as Arc<dyn Proxy>,
        ]);
        let group = policy_group(
            "lb-refresh",
            LbStrategy::RoundRobin,
            vec![Arc::clone(&slot)],
            LbHealthPolicy::default(),
        );
        group.probe_pending_initial(Duration::from_secs(1)).await;
        assert_eq!(group.health_snapshot().healthy_count, 2);

        // Provider refreshes: A keeps digest 1, B changes to digest 99, C is added.
        let a2 = PolicyMockProxy::new("A", "sub-1", 1, false);
        let b2 = PolicyMockProxy::new("B", "sub-1", 99, false);
        let c2 = PolicyMockProxy::new("C", "sub-1", 3, false);
        *slot.write() = vec![
            Arc::clone(&a2) as Arc<dyn Proxy>,
            Arc::clone(&b2) as Arc<dyn Proxy>,
            Arc::clone(&c2) as Arc<dyn Proxy>,
        ];

        let snap = group.health_snapshot();
        assert_eq!(snap.healthy_count, 1, "only unchanged A stays healthy");
        assert_eq!(
            snap.probing_count, 2,
            "changed B and new C reset to probing"
        );
        let a_snap = snap.members.iter().find(|m| m.name == "A").unwrap();
        let b_snap = snap.members.iter().find(|m| m.name == "B").unwrap();
        let c_snap = snap.members.iter().find(|m| m.name == "C").unwrap();
        assert_eq!(a_snap.status, MemberProbeStatus::Healthy);
        assert_eq!(b_snap.status, MemberProbeStatus::Probing);
        assert_eq!(c_snap.status, MemberProbeStatus::Probing);
    }

    #[tokio::test]
    async fn health_policy_two_groups_different_probe_targets_isolated() {
        let shared = PolicyMockProxy::new("shared", "sub-1", 1, false);
        let shared_dyn: Arc<dyn Proxy> = Arc::clone(&shared) as Arc<dyn Proxy>;

        let g1 = LoadBalanceGroup::new_with_providers(
            "g1",
            vec![],
            LbStrategy::RoundRobin,
            vec![slot_of(vec![Arc::clone(&shared_dyn)])],
        )
        .with_test_url("http://probe-ok.test/204".to_string())
        .with_expected_status("204".to_string())
        .with_health_policy(LbHealthPolicy {
            failure_threshold: 1,
            ..LbHealthPolicy::default()
        });

        let g2 = LoadBalanceGroup::new_with_providers(
            "g2",
            vec![],
            LbStrategy::RoundRobin,
            vec![slot_of(vec![shared_dyn])],
        )
        .with_test_url("http://probe-fail.test/204".to_string())
        .with_expected_status("204".to_string())
        .with_health_policy(LbHealthPolicy {
            failure_threshold: 1,
            ..LbHealthPolicy::default()
        });

        shared.set_probe_status(Some(204));
        g1.probe_pending_initial(Duration::from_secs(1)).await;
        shared.set_probe_status(Some(500));
        g2.probe_pending_initial(Duration::from_secs(1)).await;

        assert_eq!(g1.health_snapshot().healthy_count, 1);
        assert_eq!(g2.health_snapshot().healthy_count, 0);
        assert!(g1.select(&Metadata::default()).is_some());
        assert!(g2.select(&Metadata::default()).is_none());
        assert_eq!(
            shared.probe_count(),
            2,
            "each group probed independently without mutating shared leaf health"
        );
    }
}
