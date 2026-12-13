use crate::health::{self, UrlTestError};
use futures::{stream, StreamExt};
use meow_common::Proxy;
use parking_lot::Mutex;
use smol_str::SmolStr;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Notify;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LbHealthPolicy {
    pub require_initial_probe: bool,
    pub failure_threshold: u32,
    pub recovery_threshold: u32,
    pub confirm_delay: Duration,
    pub evict_on_refused: bool,
    pub dial_failover: bool,
}

impl Default for LbHealthPolicy {
    fn default() -> Self {
        Self {
            require_initial_probe: true,
            failure_threshold: 2,
            recovery_threshold: 2,
            confirm_delay: Duration::from_millis(1000),
            evict_on_refused: true,
            dial_failover: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberProbeStatus {
    Probing,
    Healthy,
    Evicted,
}

impl MemberProbeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Probing => "probing",
            Self::Healthy => "healthy",
            Self::Evicted => "evicted",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupHealthStatus {
    Available,
    Probing,
    NoHealthyNodes,
    NoMatchedNodes,
}

impl GroupHealthStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Probing => "probing",
            Self::NoHealthyNodes => "no_healthy_nodes",
            Self::NoMatchedNodes => "no_matched_nodes",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MemberKey {
    pub source: SmolStr,
    pub name: SmolStr,
}

pub(crate) fn member_identity(proxy: &Arc<dyn Proxy>) -> (MemberKey, Option<SmolStr>, [u8; 32]) {
    if let Some(node) = proxy.app_route_node() {
        let source = node
            .source_id
            .clone()
            .or_else(|| node.provider.clone())
            .unwrap_or_default();
        return (
            MemberKey {
                source,
                name: SmolStr::new(proxy.name()),
            },
            node.source_label.clone(),
            node.digest,
        );
    }
    (
        MemberKey {
            source: SmolStr::default(),
            name: SmolStr::new(proxy.name()),
        },
        None,
        [0u8; 32],
    )
}

#[derive(Clone, Debug)]
struct MemberHealthEntry {
    source_label: Option<SmolStr>,
    digest: [u8; 32],
    status: MemberProbeStatus,
    consecutive_successes: u32,
    consecutive_failures: u32,
    last_delay_ms: Option<u16>,
    last_error: Option<String>,
    last_checked_at: Option<SystemTime>,
    reason: Option<String>,
}

impl MemberHealthEntry {
    fn new(source_label: Option<SmolStr>, digest: [u8; 32], require_initial_probe: bool) -> Self {
        Self {
            source_label,
            digest,
            status: if require_initial_probe {
                MemberProbeStatus::Probing
            } else {
                MemberProbeStatus::Healthy
            },
            consecutive_successes: 0,
            consecutive_failures: 0,
            last_delay_ms: None,
            last_error: None,
            last_checked_at: None,
            reason: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailoverRecord {
    pub at: SystemTime,
    pub from_source: SmolStr,
    pub from_name: SmolStr,
    pub to_source: SmolStr,
    pub to_name: SmolStr,
    pub reason: String,
    pub succeeded: bool,
}

#[derive(Clone, Debug)]
pub struct MemberHealthSnapshot {
    pub source: SmolStr,
    pub source_label: Option<SmolStr>,
    pub name: SmolStr,
    pub adapter_type: meow_common::AdapterType,
    pub udp: bool,
    pub status: MemberProbeStatus,
    pub consecutive_successes: u32,
    pub consecutive_failures: u32,
    pub last_delay_ms: Option<u16>,
    pub last_error: Option<String>,
    pub last_checked_at: Option<SystemTime>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct GroupHealthSnapshot {
    pub group: SmolStr,
    pub strategy: &'static str,
    pub health_policy_enabled: bool,
    pub probe_url: String,
    pub expected_status: String,
    pub interval_secs: u64,
    pub timeout_ms: u64,
    pub lazy: bool,
    pub matched_count: usize,
    pub healthy_count: usize,
    pub probing_count: usize,
    pub evicted_count: usize,
    pub group_status: GroupHealthStatus,
    pub members: Vec<MemberHealthSnapshot>,
    pub last_failover: Option<FailoverRecord>,
}

#[derive(Clone)]
pub struct LbHealthHandoff {
    entries: HashMap<MemberKey, MemberHealthEntry>,
    last_failover: Option<FailoverRecord>,
}

#[derive(Clone)]
pub(crate) struct ProbeCandidate {
    pub key: MemberKey,
    pub source_label: Option<SmolStr>,
    pub digest: [u8; 32],
    pub proxy: Arc<dyn Proxy>,
}

#[derive(Default)]
struct State {
    entries: HashMap<MemberKey, MemberHealthEntry>,
    pending_retests: HashMap<MemberKey, Instant>,
    in_flight: HashSet<MemberKey>,
    retest_after_inflight: HashSet<MemberKey>,
    last_failover: Option<FailoverRecord>,
}

pub(crate) struct LbHealthRegistry {
    policy: LbHealthPolicy,
    state: Mutex<State>,
    probe_wake: Arc<Notify>,
}

impl LbHealthRegistry {
    pub(crate) fn new(policy: LbHealthPolicy) -> Self {
        Self {
            policy,
            state: Mutex::new(State::default()),
            probe_wake: Arc::new(Notify::new()),
        }
    }

    pub(crate) fn policy(&self) -> &LbHealthPolicy {
        &self.policy
    }

    pub(crate) fn probe_wake(&self) -> &Arc<Notify> {
        &self.probe_wake
    }

    pub(crate) fn is_healthy(&self, proxy: &Arc<dyn Proxy>) -> bool {
        let (key, _, digest) = member_identity(proxy);
        let state = self.state.lock();
        match state.entries.get(&key) {
            Some(entry) if entry.digest == digest => entry.status == MemberProbeStatus::Healthy,
            _ => !self.policy.require_initial_probe,
        }
    }

    pub(crate) fn last_delay_if_healthy(&self, proxy: &Arc<dyn Proxy>) -> Option<u16> {
        let (key, _, digest) = member_identity(proxy);
        let state = self.state.lock();
        let entry = state.entries.get(&key)?;
        (entry.digest == digest && entry.status == MemberProbeStatus::Healthy)
            .then_some(entry.last_delay_ms)
            .flatten()
    }

    /// Reconcile the registry against the current snapshot of group members.
    /// Returns all members currently in `Probing` status so callers can probe
    /// them immediately.
    pub(crate) fn sync_members(&self, members: &[Arc<dyn Proxy>]) -> Vec<ProbeCandidate> {
        let mut state = self.state.lock();
        sync_members_locked(&mut state, &self.policy, members)
    }

    pub(crate) fn request_retest(&self, key: MemberKey, delay: Duration) {
        let mut state = self.state.lock();
        if state.in_flight.contains(&key) {
            state.retest_after_inflight.insert(key);
            return;
        }
        let target_at = Instant::now() + delay;
        state
            .pending_retests
            .entry(key)
            .and_modify(|existing| {
                if target_at < *existing {
                    *existing = target_at;
                }
            })
            .or_insert(target_at);
        drop(state);
        self.probe_wake.notify_one();
    }

    pub(crate) fn evict_immediately(&self, proxy: &Arc<dyn Proxy>, reason: String) {
        let (key, source_label, digest) = member_identity(proxy);
        let mut state = self.state.lock();
        let entry = state.entries.entry(key.clone()).or_insert_with(|| {
            MemberHealthEntry::new(source_label, digest, self.policy.require_initial_probe)
        });
        entry.digest = digest;
        entry.status = MemberProbeStatus::Evicted;
        entry.consecutive_successes = 0;
        entry.consecutive_failures = entry
            .consecutive_failures
            .max(self.policy.failure_threshold);
        entry.last_delay_ms = None;
        entry.last_error = Some(reason.clone());
        entry.last_checked_at = Some(SystemTime::now());
        entry.reason = Some(reason);
        state.pending_retests.remove(&key);
        state.retest_after_inflight.remove(&key);
    }

    pub(crate) fn record_failover(&self, record: FailoverRecord) {
        self.state.lock().last_failover = Some(record);
    }

    pub(crate) fn next_pending_delay(&self) -> Option<Duration> {
        let state = self.state.lock();
        let now = Instant::now();
        state
            .pending_retests
            .values()
            .map(|at| at.saturating_duration_since(now))
            .min()
    }

    pub(crate) fn drain_due_retests(
        &self,
        members: &[Arc<dyn Proxy>],
        include_probing: bool,
    ) -> Vec<ProbeCandidate> {
        let mut state = self.state.lock();
        let probing = sync_members_locked(&mut state, &self.policy, members);
        let now = Instant::now();
        let mut selected_keys = HashSet::new();
        let mut out = Vec::new();

        if include_probing {
            for candidate in probing {
                if !state.in_flight.contains(&candidate.key)
                    && selected_keys.insert(candidate.key.clone())
                {
                    state.pending_retests.remove(&candidate.key);
                    out.push(candidate);
                }
            }
        }

        let due_keys: Vec<MemberKey> = state
            .pending_retests
            .iter()
            .filter_map(|(k, at)| (*at <= now).then_some(k.clone()))
            .collect();
        for key in due_keys {
            state.pending_retests.remove(&key);
            if state.in_flight.contains(&key) || !selected_keys.insert(key.clone()) {
                continue;
            }
            if let Some(proxy) = members.iter().find(|p| member_identity(p).0 == key) {
                let (_, source_label, digest) = member_identity(proxy);
                out.push(ProbeCandidate {
                    key,
                    source_label,
                    digest,
                    proxy: Arc::clone(proxy),
                });
            }
        }
        out
    }

    pub(crate) fn all_candidates(&self, members: &[Arc<dyn Proxy>]) -> Vec<ProbeCandidate> {
        let mut state = self.state.lock();
        let _ = sync_members_locked(&mut state, &self.policy, members);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for proxy in members {
            let (key, source_label, digest) = member_identity(proxy);
            if seen.insert(key.clone()) {
                out.push(ProbeCandidate {
                    key,
                    source_label,
                    digest,
                    proxy: Arc::clone(proxy),
                });
            }
        }
        out
    }

    pub(crate) async fn probe_candidates(
        &self,
        candidates: Vec<ProbeCandidate>,
        url: &str,
        expected_status: Option<&str>,
        timeout: Duration,
    ) -> usize {
        if candidates.is_empty() {
            return 0;
        }
        let mut run_list = Vec::with_capacity(candidates.len());
        {
            let mut state = self.state.lock();
            for c in candidates {
                if state.in_flight.insert(c.key.clone()) {
                    state.pending_retests.remove(&c.key);
                    run_list.push(c);
                }
            }
        }
        if run_list.is_empty() {
            return 0;
        }

        struct InFlightGuard<'a> {
            registry: &'a LbHealthRegistry,
            keys: Vec<MemberKey>,
            completed: bool,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                if !self.completed {
                    let mut state = self.registry.state.lock();
                    for k in &self.keys {
                        state.in_flight.remove(k);
                    }
                }
            }
        }

        let mut guard = InFlightGuard {
            registry: self,
            keys: run_list.iter().map(|c| c.key.clone()).collect(),
            completed: false,
        };

        let results: Vec<(ProbeCandidate, Result<u16, UrlTestError>)> = stream::iter(run_list)
            .map(|candidate| async move {
                let _permit = health::global_delay_probe_limiter()
                    .acquire()
                    .await
                    .expect("global delay probe semaphore is never closed");
                let res = health::isolated_url_test(
                    candidate.proxy.as_ref(),
                    url,
                    expected_status,
                    timeout,
                )
                .await;
                (candidate, res)
            })
            .buffer_unordered(health::PROVIDER_HEALTHCHECK_CONCURRENCY)
            .collect()
            .await;

        guard.completed = true;

        let mut wake_needed = false;
        let mut healthy_or_passed = 0usize;
        {
            let mut state = self.state.lock();
            let now_sys = SystemTime::now();
            let now_inst = Instant::now();
            for (candidate, res) in results {
                state.in_flight.remove(&candidate.key);
                let retest_queued = state.retest_after_inflight.remove(&candidate.key);
                let Some(entry) = state.entries.get_mut(&candidate.key) else {
                    continue;
                };
                if entry.digest != candidate.digest {
                    // Node config changed mid-probe; ignore stale outcome.
                    continue;
                }
                entry.source_label = candidate.source_label;
                entry.last_checked_at = Some(now_sys);

                match res {
                    Ok(delay) if delay > 0 => {
                        healthy_or_passed += 1;
                        entry.last_delay_ms = Some(delay);
                        entry.last_error = None;
                        entry.consecutive_failures = 0;
                        match entry.status {
                            MemberProbeStatus::Probing => {
                                entry.status = MemberProbeStatus::Healthy;
                                entry.consecutive_successes = 1;
                                entry.reason = None;
                            }
                            MemberProbeStatus::Healthy => {
                                entry.consecutive_successes =
                                    entry.consecutive_successes.saturating_add(1);
                                entry.reason = None;
                            }
                            MemberProbeStatus::Evicted => {
                                entry.consecutive_successes =
                                    entry.consecutive_successes.saturating_add(1);
                                if entry.consecutive_successes >= self.policy.recovery_threshold {
                                    entry.status = MemberProbeStatus::Healthy;
                                    entry.reason = None;
                                }
                            }
                        }
                    }
                    Ok(_) | Err(_) => {
                        let err_msg = match res {
                            Err(UrlTestError::Timeout) => "probe timed out".to_string(),
                            Err(UrlTestError::Transport(msg)) => msg,
                            Ok(_) => "probe returned zero delay".to_string(),
                        };
                        entry.last_delay_ms = None;
                        entry.last_error = Some(err_msg.clone());
                        entry.consecutive_successes = 0;
                        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                        match entry.status {
                            MemberProbeStatus::Healthy => {
                                if entry.consecutive_failures >= self.policy.failure_threshold {
                                    entry.status = MemberProbeStatus::Evicted;
                                    entry.reason = Some(format!(
                                        "consecutive probe failures ({}): {err_msg}",
                                        entry.consecutive_failures
                                    ));
                                } else {
                                    // First failure: schedule a bounded confirmation probe.
                                    let confirm_at = now_inst + self.policy.confirm_delay;
                                    state
                                        .pending_retests
                                        .entry(candidate.key.clone())
                                        .and_modify(|existing| {
                                            if confirm_at < *existing {
                                                *existing = confirm_at;
                                            }
                                        })
                                        .or_insert(confirm_at);
                                    wake_needed = true;
                                }
                            }
                            MemberProbeStatus::Probing | MemberProbeStatus::Evicted => {
                                entry.reason = Some(err_msg);
                            }
                        }
                    }
                }

                if retest_queued {
                    state
                        .pending_retests
                        .entry(candidate.key)
                        .and_modify(|existing| {
                            if now_inst < *existing {
                                *existing = now_inst;
                            }
                        })
                        .or_insert(now_inst);
                    wake_needed = true;
                }
            }
        }
        if wake_needed {
            self.probe_wake.notify_one();
        }
        healthy_or_passed
    }

    pub(crate) fn snapshot(
        &self,
        meta: GroupSnapshotMeta<'_>,
        members: &[Arc<dyn Proxy>],
    ) -> GroupHealthSnapshot {
        let mut state = self.state.lock();
        let _ = sync_members_locked(&mut state, &self.policy, members);

        let mut seen = HashSet::new();
        let mut member_snaps = Vec::new();
        let mut healthy_count = 0usize;
        let mut probing_count = 0usize;
        let mut evicted_count = 0usize;

        for proxy in members {
            let (key, source_label, _) = member_identity(proxy);
            if !seen.insert(key.clone()) {
                continue;
            }
            if let Some(entry) = state.entries.get(&key) {
                match entry.status {
                    MemberProbeStatus::Healthy => healthy_count += 1,
                    MemberProbeStatus::Probing => probing_count += 1,
                    MemberProbeStatus::Evicted => evicted_count += 1,
                }
                member_snaps.push(MemberHealthSnapshot {
                    source: key.source,
                    source_label: entry.source_label.clone().or(source_label),
                    name: key.name,
                    adapter_type: proxy.adapter_type(),
                    udp: proxy.support_udp(),
                    status: entry.status,
                    consecutive_successes: entry.consecutive_successes,
                    consecutive_failures: entry.consecutive_failures,
                    last_delay_ms: entry.last_delay_ms,
                    last_error: entry.last_error.clone(),
                    last_checked_at: entry.last_checked_at,
                    reason: entry.reason.clone(),
                });
            }
        }

        let matched_count = member_snaps.len();
        let group_status = if matched_count == 0 {
            GroupHealthStatus::NoMatchedNodes
        } else if healthy_count > 0 {
            GroupHealthStatus::Available
        } else if probing_count > 0 {
            GroupHealthStatus::Probing
        } else {
            GroupHealthStatus::NoHealthyNodes
        };

        GroupHealthSnapshot {
            group: SmolStr::new(meta.group_name),
            strategy: meta.strategy,
            health_policy_enabled: true,
            probe_url: meta.probe_url.to_string(),
            expected_status: meta.expected_status.to_string(),
            interval_secs: meta.interval_secs,
            timeout_ms: meta.timeout_ms,
            lazy: meta.lazy,
            matched_count,
            healthy_count,
            probing_count,
            evicted_count,
            group_status,
            members: member_snaps,
            last_failover: state.last_failover.clone(),
        }
    }

    pub(crate) fn export_handoff(&self) -> LbHealthHandoff {
        let state = self.state.lock();
        LbHealthHandoff {
            entries: state.entries.clone(),
            last_failover: state.last_failover.clone(),
        }
    }

    pub(crate) fn install_handoff(&self, handoff: LbHealthHandoff, members: &[Arc<dyn Proxy>]) {
        let mut state = self.state.lock();
        state.entries = handoff.entries;
        state.last_failover = handoff.last_failover;
        let _ = sync_members_locked(&mut state, &self.policy, members);
    }
}

#[derive(Clone, Copy)]
pub(crate) struct GroupSnapshotMeta<'a> {
    pub group_name: &'a str,
    pub strategy: &'static str,
    pub probe_url: &'a str,
    pub expected_status: &'a str,
    pub interval_secs: u64,
    pub timeout_ms: u64,
    pub lazy: bool,
}

fn sync_members_locked(
    state: &mut State,
    policy: &LbHealthPolicy,
    members: &[Arc<dyn Proxy>],
) -> Vec<ProbeCandidate> {
    let mut active_keys = HashSet::with_capacity(members.len());
    let mut probing = Vec::new();
    for proxy in members {
        let (key, source_label, digest) = member_identity(proxy);
        if !active_keys.insert(key.clone()) {
            continue;
        }
        let needs_probe = match state.entries.get_mut(&key) {
            Some(entry) if entry.digest == digest => {
                entry.source_label = source_label.clone();
                entry.status == MemberProbeStatus::Probing
            }
            Some(entry) => {
                // Normalized connection parameters changed -> reset and re-verify.
                *entry = MemberHealthEntry::new(
                    source_label.clone(),
                    digest,
                    policy.require_initial_probe,
                );
                state.pending_retests.remove(&key);
                state.retest_after_inflight.remove(&key);
                entry.status == MemberProbeStatus::Probing
            }
            None => {
                let entry = MemberHealthEntry::new(
                    source_label.clone(),
                    digest,
                    policy.require_initial_probe,
                );
                let is_probing = entry.status == MemberProbeStatus::Probing;
                state.entries.insert(key.clone(), entry);
                is_probing
            }
        };
        if needs_probe {
            probing.push(ProbeCandidate {
                key,
                source_label,
                digest,
                proxy: Arc::clone(proxy),
            });
        }
    }
    state.entries.retain(|k, _| active_keys.contains(k));
    state.pending_retests.retain(|k, _| active_keys.contains(k));
    state
        .retest_after_inflight
        .retain(|k| active_keys.contains(k));
    probing
}
