//! Per-member circuit breaker, passive connection quality observer, and
//! multi-dimensional scoring shared by `UrlTestGroup`, `FallbackGroup`, and
//! `AutoGroup` (see `docs/specs/group-auto-switching.md`).

use meow_common::{AdapterType, MeowError, Metadata, Proxy, ProxyConn, Result};
use parking_lot::Mutex;
use smol_str::SmolStr;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_WINDOW_SAMPLES: usize = 64;
const THROUGHPUT_MIN_BYTES: u64 = 256 * 1024;
const THROUGHPUT_MIN_ELAPSED: Duration = Duration::from_millis(200);
const RTT_EWMA_ALPHA: f64 = 0.30;
const JITTER_EWMA_ALPHA: f64 = 0.25;
const TTFB_EWMA_ALPHA: f64 = 0.25;
const THROUGHPUT_EWMA_ALPHA: f64 = 0.25;
const DEFAULT_HEDGE_MIN_MS: u64 = 250;
const DEFAULT_HEDGE_MAX_MS: u64 = 800;
const DEFAULT_HEDGE_UNPROBED_MS: u64 = 400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitStateKind {
    Healthy,
    Open,
    HalfOpen,
}

impl CircuitStateKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CircuitState {
    Healthy,
    Open {
        until: Instant,
        backoff_step: u8,
    },
    HalfOpen {
        consecutive_successes: u32,
        backoff_step: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    Refused,
    Timeout,
    DialOther,
    EarlyClose,
    TtfbStall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutcomeKind {
    Success,
    Failure(FailureKind),
}

/// Automatic switching policy presets for `auto`, `url-test`, and `fallback`
/// groups (configurable globally via top-level `switch-strategy:` or per group).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SwitchStrategy {
    /// Balanced default: circuit breaking and sequential dial failover enabled,
    /// concurrent hedge dialing disabled, and relaxed thresholds to avoid
    /// switching on short-lived network jitter or long-TTFB AI responses.
    #[default]
    Balanced,
    /// High-stability preset: high error tolerance, longer cooldown/hysteresis,
    /// no concurrent hedge dialing, and throughput penalties disabled.
    Conservative,
    /// High-responsiveness preset matching the aggressive original defaults
    /// (`50ms` tolerance, `5s` TTFB stall, `2` timeouts in `30s`, `1` refused
    /// trip, concurrent `hedge_dial`).
    Sensitive,
    /// Upstream Clash/mihomo-style passive mode: disables local circuit-breaker
    /// quality tracking, dial failover, and hedge dialing, relying purely on
    /// periodic health-check delays.
    Classic,
}

impl SwitchStrategy {
    /// Parse a YAML/config `switch-strategy` value (`balanced`, `conservative`,
    /// `sensitive`, `classic`), ignoring surrounding whitespace and ASCII case.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "balanced" => Some(Self::Balanced),
            "conservative" => Some(Self::Conservative),
            "sensitive" => Some(Self::Sensitive),
            "classic" => Some(Self::Classic),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Conservative => "conservative",
            Self::Sensitive => "sensitive",
            Self::Classic => "classic",
        }
    }
}

impl std::fmt::Display for SwitchStrategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug)]
pub struct QualityPolicy {
    pub window: Duration,
    pub refused_threshold: u32,
    pub timeout_threshold: u32,
    pub other_error_threshold: u32,
    pub soft_fault_threshold: u32,
    pub recovery_threshold: u32,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    pub ttfb_stall_threshold: Duration,
    pub slow_throughput_bps: f64,
}

impl Default for QualityPolicy {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(30),
            refused_threshold: 1,
            timeout_threshold: 2,
            other_error_threshold: 3,
            soft_fault_threshold: 3,
            recovery_threshold: 2,
            base_backoff: Duration::from_secs(15),
            max_backoff: Duration::from_secs(120),
            ttfb_stall_threshold: Duration::from_secs(5),
            slow_throughput_bps: 200.0 * 1024.0,
        }
    }
}

impl QualityPolicy {
    /// Returns the built-in quality policy preset for `strategy`.
    pub fn for_strategy(strategy: SwitchStrategy) -> Self {
        match strategy {
            SwitchStrategy::Balanced => Self {
                window: Duration::from_secs(45),
                refused_threshold: 2,
                timeout_threshold: 3,
                other_error_threshold: 4,
                soft_fault_threshold: 5,
                recovery_threshold: 2,
                base_backoff: Duration::from_secs(20),
                max_backoff: Duration::from_secs(120),
                ttfb_stall_threshold: Duration::from_secs(10),
                slow_throughput_bps: 100.0 * 1024.0,
            },
            SwitchStrategy::Conservative | SwitchStrategy::Classic => Self {
                window: Duration::from_secs(60),
                refused_threshold: 2,
                timeout_threshold: 4,
                other_error_threshold: 5,
                soft_fault_threshold: 6,
                recovery_threshold: 2,
                base_backoff: Duration::from_secs(30),
                max_backoff: Duration::from_secs(180),
                ttfb_stall_threshold: Duration::from_secs(15),
                slow_throughput_bps: 0.0,
            },
            SwitchStrategy::Sensitive => Self::default(),
        }
    }
}

/// Diagnostic snapshot for one group member, exposed via REST API / tests.
#[derive(Clone, Debug)]
pub struct MemberQualitySnapshot {
    pub circuit_state: CircuitStateKind,
    pub effective_cost_ms: Option<f64>,
    pub rtt_ewma_ms: Option<f64>,
    pub jitter_ms: f64,
    pub ttfb_ewma_ms: Option<f64>,
    pub fail_rate: f64,
    pub throughput_kbps: Option<f64>,
}

struct MemberState {
    circuit: CircuitState,
    outcomes: VecDeque<(Instant, OutcomeKind)>,
    rtt_ewma_ms: Option<f64>,
    rtt_jitter_ms: f64,
    ttfb_ewma_ms: Option<f64>,
    throughput_bps_ewma: Option<f64>,
}

impl Default for MemberState {
    fn default() -> Self {
        Self {
            circuit: CircuitState::Healthy,
            outcomes: VecDeque::new(),
            rtt_ewma_ms: None,
            rtt_jitter_ms: 0.0,
            ttfb_ewma_ms: None,
            throughput_bps_ewma: None,
        }
    }
}

impl MemberState {
    fn prune(&mut self, now: Instant, window: Duration) {
        while let Some(&(ts, _)) = self.outcomes.front() {
            if now.saturating_duration_since(ts) > window
                || self.outcomes.len() > MAX_WINDOW_SAMPLES
            {
                self.outcomes.pop_front();
            } else {
                break;
            }
        }
    }

    fn push_outcome(&mut self, now: Instant, outcome: OutcomeKind, window: Duration) {
        self.prune(now, window);
        if self.outcomes.len() >= MAX_WINDOW_SAMPLES {
            self.outcomes.pop_front();
        }
        self.outcomes.push_back((now, outcome));
    }

    fn fail_rate(&mut self, now: Instant, window: Duration) -> f64 {
        self.prune(now, window);
        if self.outcomes.is_empty() {
            return 0.0;
        }
        let failures = self
            .outcomes
            .iter()
            .filter(|(_, o)| matches!(o, OutcomeKind::Failure(_)))
            .count();
        failures as f64 / self.outcomes.len() as f64
    }

    fn count_failures_matching(&self, pred: impl Fn(FailureKind) -> bool) -> u32 {
        self.outcomes
            .iter()
            .filter(|(_, o)| matches!(o, OutcomeKind::Failure(k) if pred(*k)))
            .count() as u32
    }

    fn backoff_duration(&self, step: u8, policy: &QualityPolicy) -> Duration {
        let factor = 1u32.checked_shl(u32::from(step.min(6))).unwrap_or(u32::MAX);
        policy
            .base_backoff
            .saturating_mul(factor)
            .min(policy.max_backoff)
    }

    fn trip_open(&mut self, now: Instant, policy: &QualityPolicy) {
        let next_step = match self.circuit {
            CircuitState::Healthy => 0,
            CircuitState::Open { backoff_step, .. }
            | CircuitState::HalfOpen { backoff_step, .. } => backoff_step.saturating_add(1).min(4),
        };
        let dur = self.backoff_duration(next_step, policy);
        self.circuit = CircuitState::Open {
            until: now + dur,
            backoff_step: next_step,
        };
    }

    fn refresh_circuit(&mut self, now: Instant) -> CircuitStateKind {
        match self.circuit {
            CircuitState::Healthy => CircuitStateKind::Healthy,
            CircuitState::Open {
                until,
                backoff_step,
            } => {
                if now >= until {
                    self.circuit = CircuitState::HalfOpen {
                        consecutive_successes: 0,
                        backoff_step,
                    };
                    CircuitStateKind::HalfOpen
                } else {
                    CircuitStateKind::Open
                }
            }
            CircuitState::HalfOpen { .. } => CircuitStateKind::HalfOpen,
        }
    }

    fn on_success(&mut self, now: Instant, policy: &QualityPolicy) {
        self.push_outcome(now, OutcomeKind::Success, policy.window);
        match self.circuit {
            CircuitState::Healthy => {}
            CircuitState::Open { .. } => {
                // An explicit probe or forced dial succeeded while open:
                // advance toward recovery cleanly.
                if policy.recovery_threshold <= 1 {
                    self.circuit = CircuitState::Healthy;
                } else {
                    self.circuit = CircuitState::HalfOpen {
                        consecutive_successes: 1,
                        backoff_step: 0,
                    };
                }
            }
            CircuitState::HalfOpen {
                consecutive_successes,
                backoff_step,
            } => {
                let next = consecutive_successes.saturating_add(1);
                if next >= policy.recovery_threshold {
                    self.circuit = CircuitState::Healthy;
                } else {
                    self.circuit = CircuitState::HalfOpen {
                        consecutive_successes: next,
                        backoff_step,
                    };
                }
            }
        }
    }

    fn on_failure(&mut self, kind: FailureKind, now: Instant, policy: &QualityPolicy) -> bool {
        self.push_outcome(now, OutcomeKind::Failure(kind), policy.window);
        if matches!(self.circuit, CircuitState::HalfOpen { .. }) {
            self.trip_open(now, policy);
            return true;
        }
        let should_trip = match kind {
            FailureKind::Refused => {
                self.count_failures_matching(|k| matches!(k, FailureKind::Refused))
                    >= policy.refused_threshold.max(1)
            }
            FailureKind::Timeout => {
                self.count_failures_matching(|k| {
                    matches!(k, FailureKind::Timeout | FailureKind::Refused)
                }) >= policy.timeout_threshold
            }
            FailureKind::DialOther => {
                self.count_failures_matching(|k| {
                    matches!(
                        k,
                        FailureKind::DialOther | FailureKind::Timeout | FailureKind::Refused
                    )
                }) >= policy.other_error_threshold
            }
            FailureKind::EarlyClose | FailureKind::TtfbStall => {
                self.count_failures_matching(|k| {
                    matches!(k, FailureKind::EarlyClose | FailureKind::TtfbStall)
                }) >= policy.soft_fault_threshold
            }
        };
        if should_trip {
            self.trip_open(now, policy);
            true
        } else {
            false
        }
    }

    fn update_rtt(&mut self, delay_ms: f64) {
        match self.rtt_ewma_ms {
            Some(prev) => {
                let diff = (delay_ms - prev).abs();
                self.rtt_jitter_ms =
                    JITTER_EWMA_ALPHA * diff + (1.0 - JITTER_EWMA_ALPHA) * self.rtt_jitter_ms;
                self.rtt_ewma_ms = Some(RTT_EWMA_ALPHA * delay_ms + (1.0 - RTT_EWMA_ALPHA) * prev);
            }
            None => {
                self.rtt_ewma_ms = Some(delay_ms);
                self.rtt_jitter_ms = 0.0;
            }
        }
    }

    fn update_ttfb(&mut self, ttfb_ms: f64) {
        self.ttfb_ewma_ms = Some(match self.ttfb_ewma_ms {
            Some(prev) => TTFB_EWMA_ALPHA * ttfb_ms + (1.0 - TTFB_EWMA_ALPHA) * prev,
            None => ttfb_ms,
        });
    }

    fn update_throughput(&mut self, bps: f64) {
        self.throughput_bps_ewma = Some(match self.throughput_bps_ewma {
            Some(prev) => THROUGHPUT_EWMA_ALPHA * bps + (1.0 - THROUGHPUT_EWMA_ALPHA) * prev,
            None => bps,
        });
    }

    fn effective_cost_ms(
        &mut self,
        fallback_delay_ms: u16,
        now: Instant,
        policy: &QualityPolicy,
    ) -> Option<f64> {
        let base_rtt = self
            .rtt_ewma_ms
            .or_else(|| (fallback_delay_ms > 0).then_some(f64::from(fallback_delay_ms)))?;
        let jitter_penalty = 1.5 * self.rtt_jitter_ms;
        let ttfb_penalty = self
            .ttfb_ewma_ms
            .map_or(0.0, |ttfb| 0.5 * (ttfb - 2.0 * base_rtt).max(0.0));
        let fail_penalty = self.fail_rate(now, policy.window) * 1000.0;
        let slow_penalty = match self.throughput_bps_ewma {
            Some(bps) if policy.slow_throughput_bps > 0.0 && bps < policy.slow_throughput_bps => {
                let ratio = (1.0 - (bps / policy.slow_throughput_bps)).clamp(0.0, 1.0);
                200.0 * ratio
            }
            _ => 0.0,
        };
        Some(base_rtt + jitter_penalty + ttfb_penalty + fail_penalty + slow_penalty)
    }
}

/// Exempt built-in / virtual members whose dial errors describe the destination
/// or policy rather than proxy health.
pub fn is_exempt_member(proxy: &Arc<dyn Proxy>) -> bool {
    matches!(
        proxy.adapter_type(),
        AdapterType::Direct
            | AdapterType::Compatible
            | AdapterType::Reject
            | AdapterType::RejectDrop
            | AdapterType::Pass
            | AdapterType::PassRule
    )
}

/// Classify a dial error for circuit-breaker accounting.
/// Returns `None` for capability errors and local resource exhaustion.
pub fn classify_dial_error(err: &MeowError) -> Option<FailureKind> {
    if err.is_capability_error() || err.is_local_resource_error() {
        return None;
    }
    if let MeowError::Io(io_err) = err {
        match io_err.kind() {
            io::ErrorKind::ConnectionRefused => return Some(FailureKind::Refused),
            io::ErrorKind::TimedOut => return Some(FailureKind::Timeout),
            _ => {}
        }
    }
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("refused") {
        Some(FailureKind::Refused)
    } else if msg.contains("timed out") || msg.contains("timeout") {
        Some(FailureKind::Timeout)
    } else {
        Some(FailureKind::DialOther)
    }
}

/// Per-group store tracking circuit breaker state and passive quality metrics
/// for every member.
pub struct MemberQualityStore {
    policy: QualityPolicy,
    members: Mutex<HashMap<SmolStr, MemberState>>,
}

impl MemberQualityStore {
    pub fn new(policy: QualityPolicy) -> Self {
        Self {
            policy,
            members: Mutex::new(HashMap::new()),
        }
    }

    pub fn policy(&self) -> &QualityPolicy {
        &self.policy
    }

    /// Whether `name` is eligible for selection right now (`Healthy` or
    /// `HalfOpen`; an expired `Open` transitions to `HalfOpen`).
    pub fn is_available(&self, name: &str) -> bool {
        self.is_available_at(name, Instant::now())
    }

    pub fn is_available_at(&self, name: &str, now: Instant) -> bool {
        let mut map = self.members.lock();
        let Some(state) = map.get_mut(name) else {
            return true;
        };
        state.refresh_circuit(now) != CircuitStateKind::Open
    }

    pub fn circuit_state_at(&self, name: &str, now: Instant) -> CircuitStateKind {
        let mut map = self.members.lock();
        let Some(state) = map.get_mut(name) else {
            return CircuitStateKind::Healthy;
        };
        state.refresh_circuit(now)
    }

    /// Returns the expiry instant if `name` is currently `Open`.
    pub fn open_until(&self, name: &str) -> Option<Instant> {
        let map = self.members.lock();
        match map.get(name)?.circuit {
            CircuitState::Open { until, .. } => Some(until),
            _ => None,
        }
    }

    pub fn record_dial_success(&self, name: &str) {
        self.record_dial_success_at(name, Instant::now());
    }

    pub fn record_dial_success_at(&self, name: &str, now: Instant) {
        let mut map = self.members.lock();
        let state = map.entry(SmolStr::new(name)).or_default();
        state.on_success(now, &self.policy);
    }

    /// Record a failed dial for `name`. Returns `true` when the failure tripped
    /// the member's circuit breaker to `Open`.
    pub fn record_dial_failure(&self, name: &str, err: &MeowError) -> bool {
        self.record_dial_failure_at(name, err, Instant::now())
    }

    pub fn record_dial_failure_at(&self, name: &str, err: &MeowError, now: Instant) -> bool {
        let Some(kind) = classify_dial_error(err) else {
            return false;
        };
        let mut map = self.members.lock();
        let state = map.entry(SmolStr::new(name)).or_default();
        state.on_failure(kind, now, &self.policy)
    }

    pub fn record_soft_fault(&self, name: &str, kind: FailureKind) -> bool {
        self.record_soft_fault_at(name, kind, Instant::now())
    }

    pub fn record_soft_fault_at(&self, name: &str, kind: FailureKind, now: Instant) -> bool {
        let mut map = self.members.lock();
        let state = map.entry(SmolStr::new(name)).or_default();
        state.on_failure(kind, now, &self.policy)
    }

    pub fn record_probe_result(&self, name: &str, delay_ms: u16) {
        self.record_probe_result_at(name, delay_ms, Instant::now());
    }

    pub fn record_probe_result_at(&self, name: &str, delay_ms: u16, now: Instant) {
        let mut map = self.members.lock();
        let state = map.entry(SmolStr::new(name)).or_default();
        if delay_ms > 0 {
            state.update_rtt(f64::from(delay_ms));
            state.on_success(now, &self.policy);
        } else {
            state.on_failure(FailureKind::Timeout, now, &self.policy);
        }
    }

    pub fn record_ttfb(&self, name: &str, ttfb: Duration) {
        self.record_ttfb_at(name, ttfb, Instant::now());
    }

    pub fn record_ttfb_at(&self, name: &str, ttfb: Duration, now: Instant) {
        let mut map = self.members.lock();
        let state = map.entry(SmolStr::new(name)).or_default();
        state.update_ttfb(ttfb.as_secs_f64() * 1000.0);
        if ttfb > self.policy.ttfb_stall_threshold {
            state.on_failure(FailureKind::TtfbStall, now, &self.policy);
        }
    }

    pub fn record_throughput(&self, name: &str, bytes_per_sec: f64) {
        if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
            return;
        }
        let mut map = self.members.lock();
        let state = map.entry(SmolStr::new(name)).or_default();
        state.update_throughput(bytes_per_sec);
    }

    /// Mild latency signal when a hedged backup completes before the primary.
    pub fn record_slow_hedge_loss(&self, name: &str, elapsed: Duration) {
        let mut map = self.members.lock();
        let state = map.entry(SmolStr::new(name)).or_default();
        state.update_ttfb(elapsed.as_secs_f64() * 1000.0);
    }

    pub fn effective_cost_ms(&self, name: &str, fallback_delay_ms: u16) -> Option<f64> {
        self.effective_cost_ms_at(name, fallback_delay_ms, Instant::now())
    }

    pub fn effective_cost_ms_at(
        &self,
        name: &str,
        fallback_delay_ms: u16,
        now: Instant,
    ) -> Option<f64> {
        let mut map = self.members.lock();
        if let Some(state) = map.get_mut(name) {
            state.effective_cost_ms(fallback_delay_ms, now, &self.policy)
        } else {
            (fallback_delay_ms > 0).then_some(f64::from(fallback_delay_ms))
        }
    }

    /// Compute the stagger delay before launching a concurrent hedged dial.
    pub fn hedge_delay(
        &self,
        name: &str,
        override_ms: Option<u64>,
        fallback_delay_ms: u16,
    ) -> Duration {
        if let Some(ms) = override_ms {
            return Duration::from_millis(ms.max(50));
        }
        let map = self.members.lock();
        let rtt = map
            .get(name)
            .and_then(|s| s.rtt_ewma_ms)
            .or_else(|| (fallback_delay_ms > 0).then_some(f64::from(fallback_delay_ms)));
        match rtt {
            Some(ms) => {
                let target = (ms * 2.0).round() as u64;
                Duration::from_millis(target.clamp(DEFAULT_HEDGE_MIN_MS, DEFAULT_HEDGE_MAX_MS))
            }
            None => Duration::from_millis(DEFAULT_HEDGE_UNPROBED_MS),
        }
    }

    pub fn snapshot(&self, name: &str, fallback_delay_ms: u16) -> MemberQualitySnapshot {
        let now = Instant::now();
        let mut map = self.members.lock();
        if let Some(state) = map.get_mut(name) {
            let circuit_state = state.refresh_circuit(now);
            let fail_rate = state.fail_rate(now, self.policy.window);
            let effective_cost_ms = state.effective_cost_ms(fallback_delay_ms, now, &self.policy);
            MemberQualitySnapshot {
                circuit_state,
                effective_cost_ms,
                rtt_ewma_ms: state.rtt_ewma_ms,
                jitter_ms: state.rtt_jitter_ms,
                ttfb_ewma_ms: state.ttfb_ewma_ms,
                fail_rate,
                throughput_kbps: state.throughput_bps_ewma.map(|bps| bps / 1024.0),
            }
        } else {
            MemberQualitySnapshot {
                circuit_state: CircuitStateKind::Healthy,
                effective_cost_ms: (fallback_delay_ms > 0).then_some(f64::from(fallback_delay_ms)),
                rtt_ewma_ms: None,
                jitter_ms: 0.0,
                ttfb_ewma_ms: None,
                fail_rate: 0.0,
                throughput_kbps: None,
            }
        }
    }
}

enum ObservePhase {
    Fresh,
    AwaitingFirstByte {
        first_write_at: Instant,
    },
    Established {
        started_at: Instant,
        bytes_total: u64,
    },
    FaultReported,
}

/// Zero-hot-path-lock `ProxyConn` wrapper that passively observes TTFB,
/// early-close (`CLOSED_BEFORE_REPLY`), and large-flow throughput.
pub struct ObservedConn {
    inner: Box<dyn ProxyConn>,
    store: Arc<MemberQualityStore>,
    member: SmolStr,
    phase: ObservePhase,
}

impl ObservedConn {
    pub fn wrap(
        inner: Box<dyn ProxyConn>,
        store: Arc<MemberQualityStore>,
        member: SmolStr,
    ) -> Box<dyn ProxyConn> {
        Box::new(Self {
            inner,
            store,
            member,
            phase: ObservePhase::Fresh,
        })
    }
}

impl Drop for ObservedConn {
    fn drop(&mut self) {
        if let ObservePhase::Established {
            started_at,
            bytes_total,
        } = self.phase
        {
            if bytes_total >= THROUGHPUT_MIN_BYTES {
                let elapsed = started_at.elapsed();
                if elapsed >= THROUGHPUT_MIN_ELAPSED {
                    let bps = bytes_total as f64 / elapsed.as_secs_f64();
                    self.store.record_throughput(&self.member, bps);
                }
            }
        }
    }
}

impl AsyncRead for ObservedConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(self.inner.as_mut()).poll_read(cx, buf);
        if let Poll::Ready(ref res) = poll {
            let n = buf.filled().len().saturating_sub(before);
            match res {
                Ok(()) if n > 0 => match self.phase {
                    ObservePhase::Fresh => {
                        self.phase = ObservePhase::Established {
                            started_at: Instant::now(),
                            bytes_total: n as u64,
                        };
                    }
                    ObservePhase::AwaitingFirstByte { first_write_at } => {
                        let now = Instant::now();
                        self.store.record_ttfb_at(
                            &self.member,
                            now.saturating_duration_since(first_write_at),
                            now,
                        );
                        self.phase = ObservePhase::Established {
                            started_at: now,
                            bytes_total: n as u64,
                        };
                    }
                    ObservePhase::Established {
                        ref mut bytes_total,
                        ..
                    } => {
                        *bytes_total = bytes_total.saturating_add(n as u64);
                    }
                    ObservePhase::FaultReported => {}
                },
                Ok(()) => {
                    // Clean EOF with 0 bytes read while awaiting first reply byte.
                    if matches!(self.phase, ObservePhase::AwaitingFirstByte { .. }) {
                        self.store
                            .record_soft_fault(&self.member, FailureKind::EarlyClose);
                        self.phase = ObservePhase::FaultReported;
                    }
                }
                Err(_) => {
                    if matches!(self.phase, ObservePhase::AwaitingFirstByte { .. }) {
                        self.store
                            .record_soft_fault(&self.member, FailureKind::EarlyClose);
                        self.phase = ObservePhase::FaultReported;
                    }
                }
            }
        }
        poll
    }
}

impl AsyncWrite for ObservedConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(self.inner.as_mut()).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = poll {
            if n > 0 {
                match self.phase {
                    ObservePhase::Fresh => {
                        self.phase = ObservePhase::AwaitingFirstByte {
                            first_write_at: Instant::now(),
                        };
                    }
                    ObservePhase::Established {
                        ref mut bytes_total,
                        ..
                    } => {
                        *bytes_total = bytes_total.saturating_add(n as u64);
                    }
                    ObservePhase::AwaitingFirstByte { .. } | ObservePhase::FaultReported => {}
                }
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}

impl ProxyConn for ObservedConn {}

/// Options controlling circuit breaking, dial-time failover, and staggered hedged dialing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialResilienceOptions {
    pub circuit_breaker: bool,
    pub dial_failover: bool,
    pub hedge_dial: bool,
    pub hedge_delay_ms: Option<u64>,
    pub max_attempts: usize,
}

impl Default for DialResilienceOptions {
    fn default() -> Self {
        Self::legacy()
    }
}

impl DialResilienceOptions {
    /// Strict mihomo-compatible single-attempt behavior (no circuit breaker or failover).
    pub fn legacy() -> Self {
        Self {
            circuit_breaker: false,
            dial_failover: false,
            hedge_dial: false,
            hedge_delay_ms: None,
            max_attempts: 1,
        }
    }

    /// Sliding-window circuit breaker + sequential dial failover.
    pub fn resilient() -> Self {
        Self {
            circuit_breaker: true,
            dial_failover: true,
            hedge_dial: false,
            hedge_delay_ms: None,
            max_attempts: 2,
        }
    }

    /// Full resilience preset for `type: auto` groups.
    pub fn for_auto() -> Self {
        Self {
            circuit_breaker: true,
            dial_failover: true,
            hedge_dial: true,
            hedge_delay_ms: None,
            max_attempts: 3,
        }
    }

    /// Strategy-based dial resilience defaults for `auto`, `url-test`, and
    /// `fallback` groups.
    pub fn for_strategy(strategy: SwitchStrategy, is_auto: bool) -> Self {
        match strategy {
            SwitchStrategy::Balanced | SwitchStrategy::Conservative => Self::resilient(),
            SwitchStrategy::Sensitive => Self {
                circuit_breaker: true,
                dial_failover: true,
                hedge_dial: true,
                hedge_delay_ms: if is_auto { None } else { Some(500) },
                max_attempts: 3,
            },
            SwitchStrategy::Classic => Self::legacy(),
        }
    }
}

/// Dial TCP across an ordered list of candidates with optional sequential
/// failover and staggered concurrent hedging.
///
/// Updates `store` with dial successes/failures (skipping exempt built-in
/// members and capability/local-resource errors). Returns the winning proxy
/// and its established `ProxyConn`.
pub async fn dial_tcp_with_resilience(
    candidates: &[Arc<dyn Proxy>],
    metadata: &Metadata,
    store: &MemberQualityStore,
    options: DialResilienceOptions,
) -> Result<(Arc<dyn Proxy>, Box<dyn ProxyConn>)> {
    if candidates.is_empty() {
        return Err(MeowError::Proxy("no proxy available".into()));
    }
    let max_attempts = options.max_attempts.max(1).min(candidates.len());
    let primary = &candidates[0];

    let record_result = |proxy: &Arc<dyn Proxy>, res: &Result<Box<dyn ProxyConn>>| {
        if is_exempt_member(proxy) {
            return;
        }
        match res {
            Ok(_) => store.record_dial_success(proxy.name()),
            Err(err) => {
                store.record_dial_failure(proxy.name(), err);
            }
        }
    };

    // Fast path: single candidate or both failover and hedging disabled.
    if max_attempts == 1 || (!options.dial_failover && !options.hedge_dial) {
        let res = primary.dial_tcp(metadata).await;
        record_result(primary, &res);
        return res.map(|conn| (Arc::clone(primary), conn));
    }

    // Staggered hedged dial between candidates[0] and candidates[1].
    if options.hedge_dial && max_attempts >= 2 {
        let backup = &candidates[1];
        let delay = store.hedge_delay(primary.name(), options.hedge_delay_ms, primary.last_delay());
        let started = Instant::now();
        let mut fut0 = Box::pin(primary.dial_tcp(metadata));
        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);

        let mut next_idx = 1usize;
        let mut last_err: Option<MeowError>;

        tokio::select! {
            res0 = &mut fut0 => {
                record_result(primary, &res0);
                match res0 {
                    Ok(conn) => return Ok((Arc::clone(primary), conn)),
                    Err(err) => {
                        if !options.dial_failover || classify_dial_error(&err).is_none() {
                            return Err(err);
                        }
                        last_err = Some(err);
                    }
                }
            }
            () = &mut sleep => {
                // Primary did not finish within `delay`; race `backup` concurrently.
                next_idx = 2;
                let mut fut1 = Box::pin(backup.dial_tcp(metadata));
                tokio::select! {
                    res0 = &mut fut0 => {
                        record_result(primary, &res0);
                        match res0 {
                            Ok(conn) => return Ok((Arc::clone(primary), conn)),
                            Err(err0) => {
                                // Primary failed while backup is in-flight; await backup.
                                let res1 = fut1.await;
                                record_result(backup, &res1);
                                match res1 {
                                    Ok(conn) => return Ok((Arc::clone(backup), conn)),
                                    Err(err1) => {
                                        last_err = Some(if options.dial_failover { err1 } else { err0 });
                                        if !options.dial_failover {
                                            return Err(last_err.unwrap());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    res1 = &mut fut1 => {
                        record_result(backup, &res1);
                        match res1 {
                            Ok(conn) => {
                                if !is_exempt_member(primary) {
                                    store.record_slow_hedge_loss(primary.name(), started.elapsed());
                                }
                                return Ok((Arc::clone(backup), conn));
                            }
                            Err(_) => {
                                // Backup failed fast; still give primary a chance to finish.
                                let res0 = fut0.await;
                                record_result(primary, &res0);
                                match res0 {
                                    Ok(conn) => return Ok((Arc::clone(primary), conn)),
                                    Err(err0) => {
                                        if !options.dial_failover || classify_dial_error(&err0).is_none() {
                                            return Err(err0);
                                        }
                                        last_err = Some(err0);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Sequential failover over any remaining candidates up to `max_attempts`.
        for candidate in &candidates[next_idx..max_attempts] {
            let res = candidate.dial_tcp(metadata).await;
            record_result(candidate, &res);
            match res {
                Ok(conn) => return Ok((Arc::clone(candidate), conn)),
                Err(err) => {
                    if classify_dial_error(&err).is_none() {
                        return Err(err);
                    }
                    last_err = Some(err);
                }
            }
        }
        return Err(last_err.unwrap_or_else(|| MeowError::Proxy("all dial attempts failed".into())));
    }

    // Pure sequential Dial Failover.
    let mut last_err = None;
    for candidate in &candidates[..max_attempts] {
        let res = candidate.dial_tcp(metadata).await;
        record_result(candidate, &res);
        match res {
            Ok(conn) => return Ok((Arc::clone(candidate), conn)),
            Err(err) => {
                if classify_dial_error(&err).is_none() {
                    return Err(err);
                }
                last_err = Some(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| MeowError::Proxy("all dial attempts failed".into())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn serial_timeouts_trip_circuit_within_30s_window() {
        let store = MemberQualityStore::new(QualityPolicy::default());
        let t0 = Instant::now();
        let timeout_err = MeowError::Proxy("dial timed out".into());

        // First timeout at t=0s does not trip yet.
        assert!(!store.record_dial_failure_at("hk-1", &timeout_err, t0));
        assert!(store.is_available_at("hk-1", t0));

        // Second serial timeout at t=6s (> old 5s window!) trips the breaker.
        let t1 = t0 + Duration::from_secs(6);
        assert!(store.record_dial_failure_at("hk-1", &timeout_err, t1));
        assert!(!store.is_available_at("hk-1", t1));
        assert_eq!(store.circuit_state_at("hk-1", t1), CircuitStateKind::Open);
    }

    #[test]
    fn refused_trips_immediately_and_exponential_backoff_applies() {
        let store = MemberQualityStore::new(QualityPolicy::default());
        let t0 = Instant::now();
        let refused = MeowError::Io(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));

        assert!(store.record_dial_failure_at("hk-1", &refused, t0));
        assert_eq!(store.circuit_state_at("hk-1", t0), CircuitStateKind::Open);

        // Still open at 14s, transitions to HalfOpen at 15s.
        assert!(!store.is_available_at("hk-1", t0 + Duration::from_secs(14)));
        assert!(store.is_available_at("hk-1", t0 + Duration::from_secs(15)));
        assert_eq!(
            store.circuit_state_at("hk-1", t0 + Duration::from_secs(15)),
            CircuitStateKind::HalfOpen
        );

        // Failure in HalfOpen immediately re-opens with 30s backoff.
        let t_half = t0 + Duration::from_secs(15);
        assert!(store.record_dial_failure_at("hk-1", &refused, t_half));
        assert!(!store.is_available_at("hk-1", t_half + Duration::from_secs(29)));
        assert!(store.is_available_at("hk-1", t_half + Duration::from_secs(30)));

        // Recovery requires 2 consecutive successes.
        let t_rec = t_half + Duration::from_secs(30);
        store.record_dial_success_at("hk-1", t_rec);
        assert_eq!(
            store.circuit_state_at("hk-1", t_rec),
            CircuitStateKind::HalfOpen
        );
        store.record_dial_success_at("hk-1", t_rec + Duration::from_secs(1));
        assert_eq!(
            store.circuit_state_at("hk-1", t_rec + Duration::from_secs(1)),
            CircuitStateKind::Healthy
        );
    }

    #[test]
    fn capability_errors_never_trip_breaker() {
        let store = MemberQualityStore::new(QualityPolicy::default());
        let t0 = Instant::now();
        for i in 0..10 {
            assert!(!store.record_dial_failure_at(
                "hk-1",
                &MeowError::UdpNotSupported,
                t0 + Duration::from_millis(i * 100),
            ));
        }
        assert_eq!(
            store.circuit_state_at("hk-1", t0),
            CircuitStateKind::Healthy
        );
    }

    #[test]
    fn effective_cost_penalizes_jitter_loss_and_throttling() {
        let store = MemberQualityStore::new(QualityPolicy::default());
        let t0 = Instant::now();

        // Stable node: steady 80ms, no loss, fast throughput.
        for i in 0..5 {
            store.record_probe_result_at("stable", 80, t0 + Duration::from_secs(i));
        }
        store.record_throughput("stable", 5.0 * 1024.0 * 1024.0);

        // Jittery & throttled node: starts at 40ms but bounces and is throttled to 50 KiB/s.
        for (i, d) in [40u16, 220, 45, 240, 40].into_iter().enumerate() {
            store.record_probe_result_at("flaky", d, t0 + Duration::from_secs(i as u64));
        }
        store.record_throughput("flaky", 50.0 * 1024.0);

        let stable_cost = store
            .effective_cost_ms_at("stable", 80, t0 + Duration::from_secs(5))
            .unwrap();
        let flaky_cost = store
            .effective_cost_ms_at("flaky", 40, t0 + Duration::from_secs(5))
            .unwrap();
        assert!(
            stable_cost < flaky_cost,
            "stable ({stable_cost:.1}ms) should beat flaky/throttled ({flaky_cost:.1}ms)"
        );
    }

    #[tokio::test]
    async fn observed_conn_detects_early_close_and_records_ttfb() {
        let store = Arc::new(MemberQualityStore::new(QualityPolicy::default()));

        // Early close: peer closes immediately after client writes.
        for _ in 0..3 {
            let (client, server) = tokio::io::duplex(64);
            let mut obs = ObservedConn::wrap(
                Box::new(crate::group::test_support::DuplexConn(client)),
                Arc::clone(&store),
                SmolStr::new("zombie"),
            );
            obs.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            drop(server);
            let mut buf = [0u8; 16];
            let n = obs.read(&mut buf).await.unwrap();
            assert_eq!(n, 0);
        }
        // 3 early closes trip the breaker.
        assert!(!store.is_available("zombie"));

        // Healthy reply records TTFB.
        let (client, mut server) = tokio::io::duplex(64);
        let mut obs = ObservedConn::wrap(
            Box::new(crate::group::test_support::DuplexConn(client)),
            Arc::clone(&store),
            SmolStr::new("good"),
        );
        obs.write_all(b"ping").await.unwrap();
        server.write_all(b"pong").await.unwrap();
        let mut buf = [0u8; 16];
        let n = obs.read(&mut buf).await.unwrap();
        assert_eq!(n, 4);
        let snap = store.snapshot("good", 50);
        assert!(snap.ttfb_ewma_ms.is_some());
        assert_eq!(snap.circuit_state, CircuitStateKind::Healthy);
    }

    #[test]
    fn switch_strategy_presets_and_refused_threshold() {
        assert_eq!(SwitchStrategy::default(), SwitchStrategy::Balanced);
        assert_eq!(
            SwitchStrategy::parse("balanced"),
            Some(SwitchStrategy::Balanced)
        );
        assert_eq!(
            SwitchStrategy::parse("  Conservative "),
            Some(SwitchStrategy::Conservative)
        );
        assert_eq!(
            SwitchStrategy::parse("SENSITIVE"),
            Some(SwitchStrategy::Sensitive)
        );
        assert_eq!(
            SwitchStrategy::parse("classic"),
            Some(SwitchStrategy::Classic)
        );
        assert_eq!(SwitchStrategy::parse("invalid"), None);

        let balanced = QualityPolicy::for_strategy(SwitchStrategy::Balanced);
        assert_eq!(balanced.refused_threshold, 2);
        assert_eq!(balanced.timeout_threshold, 3);
        assert_eq!(balanced.ttfb_stall_threshold, Duration::from_secs(10));

        let conservative = QualityPolicy::for_strategy(SwitchStrategy::Conservative);
        assert_eq!(conservative.refused_threshold, 2);
        assert_eq!(conservative.timeout_threshold, 4);
        assert_eq!(conservative.slow_throughput_bps, 0.0);

        let t0 = Instant::now();
        let store = MemberQualityStore::new(balanced);
        let refused = MeowError::Io(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        store.record_dial_failure_at("n1", &refused, t0);
        assert!(
            store.is_available_at("n1", t0 + Duration::from_secs(1)),
            "Balanced strategy must tolerate a single Refused failure"
        );
        store.record_dial_failure_at("n1", &refused, t0 + Duration::from_secs(2));
        assert!(
            !store.is_available_at("n1", t0 + Duration::from_secs(3)),
            "Balanced strategy should trip Open after second Refused within window"
        );

        assert!(!DialResilienceOptions::for_strategy(SwitchStrategy::Balanced, true).hedge_dial);
        assert!(DialResilienceOptions::for_strategy(SwitchStrategy::Sensitive, true).hedge_dial);
        assert_eq!(
            DialResilienceOptions::for_strategy(SwitchStrategy::Classic, true),
            DialResilienceOptions::legacy()
        );
    }
}
