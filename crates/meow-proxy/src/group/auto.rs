//! `type: auto` proxy group: decoupled fast-fail circuit breaking, passive
//! connection quality observation, multi-dimensional `EffectiveCost` scoring,
//! anti-flapping promotion, and staggered hedged dialing
//! (see `docs/specs/group-auto-switching.md`).

use super::quality::{
    dial_tcp_with_resilience, is_exempt_member, DialResilienceOptions, MemberQualitySnapshot,
    MemberQualityStore, ObservedConn, QualityPolicy,
};
use super::selector_store::SelectorWriter;
use super::{commit_verified_pin, DialFailureTracker, LockedMembers, UsageTracker};
use async_trait::async_trait;
use meow_common::adapter::VerifiedSelectionError;
use meow_common::{
    AdapterType, ChainHealth, ChainTarget, DelayHistory, GroupDisplay, MeowError, Metadata,
    ProviderSlot, Proxy, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, ProxySelection,
    Result,
};
use parking_lot::RwLock;
use smol_str::SmolStr;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Debug)]
pub struct AutoGroupOptions {
    pub tolerance_ms: u16,
    pub relative_margin: f64,
    pub min_stay: Duration,
    pub promotion_streak: u32,
    pub resilience: DialResilienceOptions,
    pub slow_throughput_kbps: f64,
    pub quality_policy: QualityPolicy,
}

impl Default for AutoGroupOptions {
    fn default() -> Self {
        Self {
            tolerance_ms: 50,
            relative_margin: 0.20,
            min_stay: Duration::from_secs(60),
            promotion_streak: 2,
            resilience: DialResilienceOptions::for_auto(),
            slow_throughput_kbps: 200.0,
            quality_policy: QualityPolicy::default(),
        }
    }
}

impl AutoGroupOptions {
    /// Returns the built-in `AutoGroupOptions` preset for `strategy`.
    pub fn for_strategy(strategy: super::quality::SwitchStrategy) -> Self {
        use super::quality::SwitchStrategy;
        let quality_policy = QualityPolicy::for_strategy(strategy);
        match strategy {
            SwitchStrategy::Balanced => Self {
                tolerance_ms: 120,
                relative_margin: 0.30,
                min_stay: Duration::from_secs(180),
                promotion_streak: 3,
                resilience: DialResilienceOptions::for_strategy(strategy, true),
                slow_throughput_kbps: 100.0,
                quality_policy,
            },
            SwitchStrategy::Conservative => Self {
                tolerance_ms: 200,
                relative_margin: 0.40,
                min_stay: Duration::from_secs(300),
                promotion_streak: 4,
                resilience: DialResilienceOptions::for_strategy(strategy, true),
                slow_throughput_kbps: 0.0,
                quality_policy,
            },
            SwitchStrategy::Sensitive => Self {
                tolerance_ms: 50,
                relative_margin: 0.20,
                min_stay: Duration::from_secs(60),
                promotion_streak: 2,
                resilience: DialResilienceOptions::for_strategy(strategy, true),
                slow_throughput_kbps: 200.0,
                quality_policy,
            },
            SwitchStrategy::Classic => Self {
                tolerance_ms: 150,
                relative_margin: 0.30,
                min_stay: Duration::from_secs(180),
                promotion_streak: 2,
                resilience: DialResilienceOptions::for_strategy(strategy, true),
                slow_throughput_kbps: 0.0,
                quality_policy,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchReason {
    Initial,
    CircuitOpen,
    Promoted,
    Pinned,
}

impl SwitchReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::CircuitOpen => "circuit_open",
            Self::Promoted => "promoted",
            Self::Pinned => "pinned",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AutoGroupDiagnostics {
    pub last_switch_reason: Option<&'static str>,
    pub last_switch_at: Option<SystemTime>,
    pub members: HashMap<String, MemberQualitySnapshot>,
}

#[derive(Default)]
struct IncumbentState {
    current: Option<SmolStr>,
    switched_at: Option<Instant>,
    switched_at_wall: Option<SystemTime>,
    last_switch_reason: Option<SwitchReason>,
    challenger: Option<(SmolStr, u32)>,
}

pub struct AutoGroup {
    name: SmolStr,
    static_proxies: Vec<Arc<dyn Proxy>>,
    provider_slots: Vec<ProviderSlot>,
    options: AutoGroupOptions,
    fixed: RwLock<Option<SmolStr>>,
    store: Option<SelectorWriter>,
    test_url: String,
    chain_url: Option<String>,
    expected_status: String,
    incumbent: RwLock<IncumbentState>,
    health: ProxyHealth,
    display: GroupDisplay,
    usage: UsageTracker,
    dial_failures: DialFailureTracker,
    chain_health: Arc<ChainHealth>,
    quality: Arc<MemberQualityStore>,
}

impl AutoGroup {
    pub fn new(name: &str, proxies: Vec<Arc<dyn Proxy>>, options: AutoGroupOptions) -> Self {
        Self::new_with_providers(name, proxies, Vec::new(), options)
    }

    pub fn new_with_providers(
        name: &str,
        proxies: Vec<Arc<dyn Proxy>>,
        slots: Vec<ProviderSlot>,
        options: AutoGroupOptions,
    ) -> Self {
        let mut policy = options.quality_policy.clone();
        policy.slow_throughput_bps = options.slow_throughput_kbps.max(0.0) * 1024.0;
        Self {
            name: SmolStr::from(name),
            static_proxies: proxies,
            provider_slots: slots,
            options,
            fixed: RwLock::new(None),
            store: None,
            test_url: "https://www.gstatic.com/generate_204".to_string(),
            chain_url: None,
            expected_status: String::new(),
            incumbent: RwLock::new(IncumbentState::default()),
            health: ProxyHealth::new(),
            display: GroupDisplay::default(),
            usage: UsageTracker::new(),
            dial_failures: DialFailureTracker::new(),
            chain_health: Arc::new(ChainHealth::tracking_carriers()),
            quality: Arc::new(MemberQualityStore::new(policy)),
        }
    }

    #[must_use]
    pub fn with_runtime_options(
        mut self,
        test_url: String,
        expected_status: String,
        store: Option<SelectorWriter>,
    ) -> Self {
        self.test_url = test_url;
        self.expected_status = expected_status;
        self.store = store;
        self
    }

    #[must_use]
    pub fn with_chain_url(mut self, chain_url: Option<String>) -> Self {
        self.chain_url = chain_url;
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_provider_usage(mut self, providers: Vec<Arc<super::ProviderUsage>>) -> Self {
        self.usage.providers = providers;
        self
    }

    #[must_use]
    pub fn with_display(mut self, display: GroupDisplay) -> Self {
        self.display = display;
        self
    }

    pub fn quality_store(&self) -> &Arc<MemberQualityStore> {
        &self.quality
    }

    /// Return a snapshot of the group's resolved `AutoGroupOptions`.
    pub fn options(&self) -> &AutoGroupOptions {
        &self.options
    }

    pub fn diagnostics(&self) -> AutoGroupDiagnostics {
        let inc = self.incumbent.read();
        let last_switch_reason = inc.last_switch_reason.map(SwitchReason::as_str);
        let last_switch_at = inc.switched_at_wall;
        drop(inc);

        let mut members = HashMap::new();
        for p in self.member_proxy_list() {
            members.insert(
                p.name().to_string(),
                self.quality.snapshot(p.name(), p.last_delay()),
            );
        }
        AutoGroupDiagnostics {
            last_switch_reason,
            last_switch_at,
            members,
        }
    }

    fn contains_name(&self, name: &str) -> bool {
        self.static_proxies.iter().any(|p| p.name() == name)
            || self.provider_slots.iter().any(|slot| {
                let guard = super::read_provider_slot(slot);
                guard.iter().any(|p| p.name() == name)
            })
    }

    fn record_fixed(&self, name: Option<&str>) {
        let mut fixed = self.fixed.write();
        *fixed = Some(name.map_or_else(SmolStr::default, SmolStr::from));
        if let Some(store) = &self.store {
            store.record(&self.name, name.unwrap_or(""));
        }
        if name.is_some_and(|n| !n.is_empty()) {
            let mut inc = self.incumbent.write();
            inc.last_switch_reason = Some(SwitchReason::Pinned);
            inc.switched_at = Some(Instant::now());
            inc.switched_at_wall = Some(SystemTime::now());
            inc.challenger = None;
        }
    }

    async fn flush_store(&self) {
        if let Some(store) = self.store.clone() {
            if let Err(err) = tokio::task::spawn_blocking(move || store.flush()).await {
                tracing::warn!(error = %err, "selector store: flush task failed");
            }
        }
    }

    fn effective_fixed(&self) -> Option<SmolStr> {
        match self.fixed.read().clone() {
            Some(name) if !name.is_empty() => Some(name),
            Some(_) => None,
            None => self
                .store
                .as_ref()
                .and_then(|store| store.get(&self.name))
                .filter(|v| !v.is_empty())
                .map(SmolStr::from),
        }
    }

    fn fixed_proxy_if_alive(&self) -> Option<Arc<dyn Proxy>> {
        let name = self.effective_fixed()?;
        for p in &self.static_proxies {
            if p.name() == name && p.alive_for_url(&self.test_url) {
                return Some(Arc::clone(p));
            }
        }
        for slot in &self.provider_slots {
            let guard = super::read_provider_slot(slot);
            for p in guard.iter() {
                if p.name() == name && p.alive_for_url(&self.test_url) {
                    return Some(Arc::clone(p));
                }
            }
        }
        None
    }

    fn member_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .static_proxies
            .iter()
            .map(|p| p.name().to_string())
            .collect();
        for slot in &self.provider_slots {
            let guard = super::read_provider_slot(slot);
            for p in guard.iter() {
                out.push(p.name().to_string());
            }
        }
        out
    }

    fn member_proxy_list(&self) -> Vec<Arc<dyn Proxy>> {
        let mut out: Vec<Arc<dyn Proxy>> = self.static_proxies.iter().map(Arc::clone).collect();
        for slot in &self.provider_slots {
            let guard = super::read_provider_slot(slot);
            for p in guard.iter() {
                out.push(Arc::clone(p));
            }
        }
        out
    }

    fn any_member(&self, pred: impl Fn(&Arc<dyn Proxy>) -> bool) -> bool {
        if self.static_proxies.iter().any(&pred) {
            return true;
        }
        self.provider_slots
            .iter()
            .any(|slot| slot.read().iter().any(&pred))
    }

    /// Evaluate incumbent selection.
    /// - `allow_promote == false` (dial path): runs Fast Path only (0-cooldown
    ///   immediate switch if incumbent is unset/dead/circuit-open).
    /// - `allow_promote == true` (probe sweep completion): also runs Slow Path
    ///   (dual hysteresis + `min_stay` cooldown + `promotion_streak` check).
    pub(crate) fn evaluate_at(&self, allow_promote: bool, now: Instant) -> Option<Arc<dyn Proxy>> {
        if let Some(pinned) = self.fixed_proxy_if_alive() {
            return Some(pinned);
        }

        let members = self.member_proxy_list();
        if members.is_empty() {
            return None;
        }

        let mut scored_healthy: Vec<(Arc<dyn Proxy>, f64)> = Vec::new();
        for p in &members {
            if p.alive() && self.quality.is_available_at(p.name(), now) {
                let cost = self
                    .quality
                    .effective_cost_ms_at(p.name(), p.last_delay(), now)
                    .unwrap_or(f64::INFINITY);
                scored_healthy.push((Arc::clone(p), cost));
            }
        }

        // All-open / all-dead graceful fallback: pick member whose open
        // cooldown expires earliest, else first member.
        if scored_healthy.is_empty() {
            let fallback = members
                .iter()
                .min_by_key(|p| {
                    let alive_rank = u8::from(!p.alive());
                    let open_until = self.quality.open_until(p.name());
                    (alive_rank, open_until)
                })
                .cloned()?;
            let mut inc = self.incumbent.write();
            if inc.current.as_deref() != Some(fallback.name()) {
                inc.current = Some(SmolStr::from(fallback.name()));
                inc.switched_at = Some(now);
                inc.switched_at_wall = Some(SystemTime::now());
                inc.last_switch_reason = Some(SwitchReason::CircuitOpen);
                inc.challenger = None;
            }
            return Some(fallback);
        }

        scored_healthy.sort_by(|a, b| a.1.total_cmp(&b.1));
        let (best_proxy, best_cost) = &scored_healthy[0];

        let mut inc = self.incumbent.write();
        let current_entry = inc.current.as_ref().and_then(|name| {
            scored_healthy
                .iter()
                .find(|(p, _)| p.name() == name.as_str())
                .cloned()
        });

        // Fast Path: no incumbent, incumbent dead/circuit-open/removed, or
        // incumbent unprobed while a probed candidate exists.
        let Some((current_proxy, current_cost)) = current_entry else {
            let reason = if inc.current.is_none() {
                SwitchReason::Initial
            } else {
                SwitchReason::CircuitOpen
            };
            inc.current = Some(SmolStr::from(best_proxy.name()));
            inc.switched_at = Some(now);
            inc.switched_at_wall = Some(SystemTime::now());
            inc.last_switch_reason = Some(reason);
            inc.challenger = None;
            return Some(Arc::clone(best_proxy));
        };

        if !current_cost.is_finite() && best_cost.is_finite() {
            inc.current = Some(SmolStr::from(best_proxy.name()));
            inc.switched_at = Some(now);
            inc.switched_at_wall = Some(SystemTime::now());
            inc.last_switch_reason = Some(SwitchReason::Initial);
            inc.challenger = None;
            return Some(Arc::clone(best_proxy));
        }

        // Slow Path: proactive quality promotion with dual hysteresis,
        // minimum-stay cooldown, and consecutive win streak.
        if allow_promote && best_proxy.name() != current_proxy.name() && best_cost.is_finite() {
            let required_margin = f64::from(self.options.tolerance_ms)
                .max(current_cost * self.options.relative_margin);
            let clearly_better = best_cost + required_margin < current_cost;
            let cooldown_elapsed = inc
                .switched_at
                .is_none_or(|at| now.saturating_duration_since(at) >= self.options.min_stay);

            if clearly_better && cooldown_elapsed {
                let streak = match &inc.challenger {
                    Some((name, count)) if name.as_str() == best_proxy.name() => {
                        count.saturating_add(1)
                    }
                    _ => 1,
                };
                if streak >= self.options.promotion_streak.max(1) {
                    inc.current = Some(SmolStr::from(best_proxy.name()));
                    inc.switched_at = Some(now);
                    inc.switched_at_wall = Some(SystemTime::now());
                    inc.last_switch_reason = Some(SwitchReason::Promoted);
                    inc.challenger = None;
                    return Some(Arc::clone(best_proxy));
                }
                inc.challenger = Some((SmolStr::from(best_proxy.name()), streak));
            } else {
                inc.challenger = None;
            }
        } else if allow_promote {
            inc.challenger = None;
        }

        Some(current_proxy)
    }

    fn pick_for_dial(&self) -> Option<Arc<dyn Proxy>> {
        self.evaluate_at(false, Instant::now())
    }

    fn ranked_candidates(&self, primary: &Arc<dyn Proxy>, max_count: usize) -> Vec<Arc<dyn Proxy>> {
        let now = Instant::now();
        let mut out = vec![Arc::clone(primary)];
        if max_count <= 1 {
            return out;
        }
        let mut backups: Vec<(Arc<dyn Proxy>, f64)> = self
            .member_proxy_list()
            .into_iter()
            .filter(|p| {
                p.name() != primary.name()
                    && p.alive()
                    && self.quality.is_available_at(p.name(), now)
            })
            .map(|p| {
                let cost = self
                    .quality
                    .effective_cost_ms_at(p.name(), p.last_delay(), now)
                    .unwrap_or(f64::INFINITY);
                (p, cost)
            })
            .collect();
        backups.sort_by(|a, b| a.1.total_cmp(&b.1));
        for (p, _) in backups.into_iter().take(max_count - 1) {
            out.push(p);
        }
        out
    }

    fn pick_for(
        &self,
        metadata: &Metadata,
        dial: bool,
    ) -> Option<(Arc<dyn Proxy>, Option<ChainTarget>)> {
        let pick = self.pick_for_dial()?;
        let Some(target) = super::front_hop_target(&self.chain_health, metadata, dial) else {
            return Some((pick, None));
        };
        let now = Instant::now();
        let pick = super::front_hop_pick(
            &self.name,
            &self.chain_health,
            &target,
            pick,
            || {
                let mut members = self.member_proxy_list();
                members.sort_by(|a, b| {
                    let ca = self
                        .quality
                        .effective_cost_ms_at(a.name(), a.last_delay(), now)
                        .unwrap_or(f64::INFINITY);
                    let cb = self
                        .quality
                        .effective_cost_ms_at(b.name(), b.last_delay(), now)
                        .unwrap_or(f64::INFINITY);
                    ca.total_cmp(&cb)
                });
                members
            },
            |p| p.alive() && self.quality.is_available_at(p.name(), now),
            dial,
        );
        Some((pick, Some(target)))
    }

    fn current_proxy_readonly(&self) -> Option<Arc<dyn Proxy>> {
        if let Some(pinned) = self.fixed_proxy_if_alive() {
            return Some(pinned);
        }
        let name = self.incumbent.read().current.clone();
        if let Some(n) = name {
            for p in &self.static_proxies {
                if p.name() == n {
                    return Some(Arc::clone(p));
                }
            }
            for slot in &self.provider_slots {
                let guard = super::read_provider_slot(slot);
                for p in guard.iter() {
                    if p.name() == n {
                        return Some(Arc::clone(p));
                    }
                }
            }
        }
        self.pick_for_dial()
    }
}

#[async_trait]
impl ProxyAdapter for AutoGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Auto
    }

    fn addr(&self) -> &str {
        ""
    }

    fn support_udp(&self) -> bool {
        self.pick_for_dial().is_some_and(|p| p.support_udp())
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        self.usage.touch_user_traffic(metadata);
        let (proxy, front_hop) = self
            .pick_for(metadata, true)
            .ok_or_else(|| MeowError::Proxy("no proxy available".into()))?;
        if let Some(target) = &front_hop {
            super::note_front_hop_member(&self.chain_health, target, &proxy);
        }

        let is_pinned = self.fixed_proxy_if_alive().is_some();
        let use_resilience = front_hop.is_none()
            && !is_pinned
            && (self.options.resilience.dial_failover || self.options.resilience.hedge_dial);

        let (winner, conn) = if use_resilience {
            super::note_dial_pick(&self.name, &proxy);
            let candidates =
                self.ranked_candidates(&proxy, self.options.resilience.max_attempts.max(1));
            match dial_tcp_with_resilience(
                &candidates,
                metadata,
                &self.quality,
                self.options.resilience,
            )
            .await
            {
                Ok(pair) => {
                    if pair.0.name() != proxy.name() && pair.0.members().is_none() {
                        super::note_dial_pick(&self.name, &pair.0);
                    }
                    self.dial_failures.on_success();
                    pair
                }
                Err(err) => {
                    super::record_dial_failure(&self.name, &self.dial_failures, &proxy, &err, None);
                    return Err(err);
                }
            }
        } else {
            let attempt = super::DialAttempt::new(&self.name, &self.dial_failures, &proxy);
            let res = attempt.run(proxy.dial_tcp(metadata)).await;
            if !is_exempt_member(&proxy) {
                match &res {
                    Ok(_) => self.quality.record_dial_success(proxy.name()),
                    Err(err) => {
                        self.quality.record_dial_failure(proxy.name(), err);
                    }
                }
            }
            (Arc::clone(&proxy), res?)
        };

        let conn = if let Some(target) = front_hop {
            super::watch_front_hop(conn, &self.name, &self.chain_health, target, &winner)
        } else if !is_exempt_member(&winner) && !metadata.is_internal() {
            ObservedConn::wrap(
                conn,
                Arc::clone(&self.quality),
                SmolStr::from(winner.name()),
            )
        } else {
            conn
        };
        Ok(conn)
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        self.usage.touch_user_traffic(metadata);
        let lease_key = self as *const Self as usize;
        let proxy = super::udp_pick_with_lease(lease_key, || self.pick_for_dial())
            .ok_or_else(|| MeowError::Proxy("no proxy available".into()))?;
        let attempt = super::DialAttempt::new(&self.name, &self.dial_failures, &proxy);
        let res = attempt.run(proxy.dial_udp(metadata)).await;
        if !is_exempt_member(&proxy) {
            match &res {
                Ok(_) => self.quality.record_dial_success(proxy.name()),
                Err(err) => {
                    self.quality.record_dial_failure(proxy.name(), err);
                }
            }
        }
        res
    }

    fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        if touch {
            self.usage.touch_user_traffic(metadata);
        }
        if metadata.network == meow_common::Network::Udp && touch {
            let lease_key = self as *const Self as usize;
            return super::udp_pick_with_lease(lease_key, || {
                self.pick_for(metadata, false).map(|(pick, _)| pick)
            });
        }
        self.pick_for(metadata, false).map(|(pick, _)| pick)
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Proxy for AutoGroup {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn alive(&self) -> bool {
        self.health.alive() && self.any_member(|p| p.alive())
    }

    fn alive_for_url(&self, url: &str) -> bool {
        self.health.alive() && self.any_member(|p| p.alive_for_url(url))
    }

    fn is_dialer_proxy_non_transparent(&self) -> bool {
        self.pick_for_dial()
            .is_some_and(|p| p.is_dialer_proxy_non_transparent())
    }

    fn last_delay(&self) -> u16 {
        self.current_proxy_readonly().map_or(0, |p| p.last_delay())
    }

    fn last_delay_for_url(&self, url: &str) -> u16 {
        self.current_proxy_readonly()
            .map_or(0, |p| p.last_delay_for_url(url))
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.current_proxy_readonly()
            .map(|p| p.delay_history())
            .unwrap_or_default()
    }

    fn members(&self) -> Option<Vec<String>> {
        Some(self.member_names())
    }

    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        Some(self.member_proxy_list())
    }

    fn current(&self) -> Option<String> {
        self.current_proxy_readonly().map(|p| p.name().into())
    }

    fn selection(&self) -> Option<&dyn ProxySelection> {
        Some(self)
    }

    fn test_url(&self) -> Option<&str> {
        Some(&self.test_url)
    }

    fn chain_url(&self) -> Option<&str> {
        self.chain_url.as_deref()
    }

    fn expected_status(&self) -> Option<&str> {
        Some(&self.expected_status)
    }

    fn group_display(&self) -> Option<&GroupDisplay> {
        Some(&self.display)
    }

    fn usage_generation(&self) -> u64 {
        self.usage.generation()
    }

    fn chain_health(&self) -> Option<&Arc<ChainHealth>> {
        Some(&self.chain_health)
    }

    fn on_probe_result(&self, member: &str, delay_ms: u16) {
        self.quality.record_probe_result(member, delay_ms);
    }

    fn on_probe_sweep_complete(&self) {
        let _ = self.evaluate_at(true, Instant::now());
    }
}

#[async_trait]
impl ProxySelection for AutoGroup {
    async fn set(&self, name: &str) -> Result<()> {
        if !self.contains_name(name) {
            return Err(MeowError::Proxy("proxy not exist".into()));
        }
        self.record_fixed(Some(name));
        self.flush_store().await;
        Ok(())
    }

    async fn set_verified(&self, name: &str) -> std::result::Result<bool, VerifiedSelectionError> {
        let member =
            Arc::clone(LockedMembers::read(&self.static_proxies, &self.provider_slots).find(name)?);
        let changed = self.current().as_deref() != Some(name);
        commit_verified_pin(
            &self.static_proxies,
            &self.provider_slots,
            &member,
            &self.test_url,
            || self.record_fixed(Some(name)),
        )?;
        self.flush_store().await;
        Ok(changed)
    }

    fn force_set(&self, name: Option<&str>) {
        self.record_fixed(name);
    }

    fn fixed(&self) -> Option<String> {
        Some(self.effective_fixed().map(Into::into).unwrap_or_default())
    }

    fn can_unfix(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::test_support::MockProxy;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ScriptedProxy {
        name: SmolStr,
        health: ProxyHealth,
        dial_delay: Duration,
        fail: bool,
        dials: AtomicUsize,
    }

    impl ScriptedProxy {
        fn new(name: &str, dial_delay: Duration, fail: bool) -> Arc<Self> {
            let health = ProxyHealth::new();
            health.record_delay(50);
            Arc::new(Self {
                name: SmolStr::new(name),
                health,
                dial_delay,
                fail,
                dials: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait]
    impl ProxyAdapter for ScriptedProxy {
        fn name(&self) -> &str {
            &self.name
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Shadowsocks
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
        async fn dial_tcp(&self, _: &Metadata) -> Result<Box<dyn ProxyConn>> {
            self.dials.fetch_add(1, Ordering::Relaxed);
            if !self.dial_delay.is_zero() {
                tokio::time::sleep(self.dial_delay).await;
            }
            if self.fail {
                return Err(MeowError::Proxy("dial refused".into()));
            }
            let (client, _server) = tokio::io::duplex(64);
            Ok(Box::new(crate::group::test_support::DuplexConn(client)))
        }
        async fn dial_udp(&self, _: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
            Err(MeowError::UdpNotSupported)
        }
    }

    impl Proxy for ScriptedProxy {
        fn alive(&self) -> bool {
            self.health.alive()
        }
        fn alive_for_url(&self, _: &str) -> bool {
            self.alive()
        }
        fn last_delay(&self) -> u16 {
            self.health.last_delay()
        }
        fn last_delay_for_url(&self, _: &str) -> u16 {
            self.last_delay()
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            self.health.delay_history()
        }
    }

    #[test]
    fn fast_path_switches_immediately_on_circuit_open() {
        let a = MockProxy::new("hk-1");
        let b = MockProxy::new("hk-2");
        a.health().record_delay(40);
        b.health().record_delay(80);
        let group = AutoGroup::new(
            "auto",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            AutoGroupOptions::default(),
        );
        let t0 = Instant::now();
        assert_eq!(group.evaluate_at(false, t0).unwrap().name(), "hk-1");

        // Trip hk-1's circuit breaker with connection refused -> 0-cooldown switch to hk-2.
        let refused = MeowError::Proxy("connection refused".into());
        assert!(group.quality.record_dial_failure_at("hk-1", &refused, t0));
        assert_eq!(
            group
                .evaluate_at(false, t0 + Duration::from_millis(10))
                .unwrap()
                .name(),
            "hk-2"
        );
    }

    #[test]
    fn slow_path_enforces_hysteresis_cooldown_and_streak() {
        let a = MockProxy::new("hk-1");
        let b = MockProxy::new("hk-2");
        a.health().record_delay(100);
        b.health().record_delay(120);

        let group = AutoGroup::new(
            "auto",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            AutoGroupOptions {
                tolerance_ms: 50,
                relative_margin: 0.20,
                min_stay: Duration::from_secs(60),
                promotion_streak: 2,
                ..AutoGroupOptions::default()
            },
        );
        let t0 = Instant::now();
        group.quality.record_probe_result_at("hk-1", 200, t0);
        group.quality.record_probe_result_at("hk-2", 220, t0);
        assert_eq!(group.evaluate_at(true, t0).unwrap().name(), "hk-1");

        // Make hk-2 steadily faster (30ms vs 200ms, enough probes for jitter to settle)
        // while inside min_stay cooldown (10s < 60s).
        let t1 = t0 + Duration::from_secs(10);
        for _ in 0..20 {
            group.quality.record_probe_result_at("hk-2", 30, t1);
        }
        assert_eq!(
            group.evaluate_at(true, t1).unwrap().name(),
            "hk-1",
            "must stay on incumbent during min_stay cooldown"
        );

        // After cooldown (65s): 1st winning sweep builds streak=1, does not promote yet.
        let t2 = t0 + Duration::from_secs(65);
        assert_eq!(
            group.evaluate_at(true, t2).unwrap().name(),
            "hk-1",
            "1st winning sweep should not promote when promotion_streak=2"
        );

        // 2nd consecutive winning sweep promotes hk-2.
        let t3 = t0 + Duration::from_secs(66);
        assert_eq!(
            group.evaluate_at(true, t3).unwrap().name(),
            "hk-2",
            "2nd consecutive winning sweep should promote challenger"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn hedged_dial_wins_when_primary_stalls() {
        let stalled = ScriptedProxy::new("stalled", Duration::from_secs(5), false);
        let fast = ScriptedProxy::new("fast", Duration::from_millis(20), false);
        stalled.health.record_delay(40);
        fast.health.record_delay(80);

        let group = AutoGroup::new(
            "auto",
            vec![
                Arc::clone(&stalled) as Arc<dyn Proxy>,
                Arc::clone(&fast) as Arc<dyn Proxy>,
            ],
            AutoGroupOptions {
                resilience: DialResilienceOptions {
                    circuit_breaker: true,
                    dial_failover: true,
                    hedge_dial: true,
                    hedge_delay_ms: Some(200),
                    max_attempts: 2,
                },
                ..AutoGroupOptions::default()
            },
        );
        let started = tokio::time::Instant::now();
        let conn = group.dial_tcp(&Metadata::default()).await;
        assert!(conn.is_ok());
        // Should finish around 220ms (200ms hedge delay + 20ms fast dial), NOT 5s!
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "hedged dial took {:?}",
            started.elapsed()
        );
        assert_eq!(fast.dials.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn auto_group_touches_provider_usage_only_for_user_traffic() {
        let node = ScriptedProxy::new("node-1", Duration::ZERO, false);
        let usage = Arc::new(crate::group::ProviderUsage::default());
        let group = AutoGroup::new("auto", vec![node], AutoGroupOptions::default())
            .with_provider_usage(vec![Arc::clone(&usage)]);
        let window = Duration::from_secs(60);
        assert!(!usage.used_within(window));

        let internal_meta = Metadata {
            internal: true,
            ..Metadata::default()
        };
        let _ = group.dial_tcp(&internal_meta).await.unwrap();
        assert!(
            !usage.used_within(window),
            "internal probes must not mark a lazy provider active"
        );

        let _ = group.dial_tcp(&Metadata::default()).await.unwrap();
        assert!(
            usage.used_within(window),
            "user traffic dial must mark a lazy provider active"
        );
    }
}
