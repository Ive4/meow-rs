mod path;

use super::UsageTracker;
use crate::dialer::{ProxyRegistry, ProxySnapshot, RegistryCell};
use crate::health::{self, UrlTestError};
use async_trait::async_trait;
use futures::{stream, StreamExt};
use meow_common::health_check::{DEFAULT_DELAY_TEST_TIMEOUT_MS, MAX_DELAY_TEST_TIMEOUT_MS};
use meow_common::{
    AdapterType, DelayHistory, GroupDisplay, Metadata, Network, Proxy, ProxyAdapter, ProxyConn,
    ProxyHealth, ProxyPacketConn, Result,
};
use parking_lot::RwLock;
use path::{Graph, Path, PathKey, Search};
use smol_str::SmolStr;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

pub(crate) use path::{bound_front, dial_is_bound, probing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteReason {
    Selected,
    NoMatch,
    Unhealthy,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AppRouteSnapshot {
    pub selected_group: Option<String>,
    pub selected_node: Option<String>,
    pub reason: RouteReason,
}

pub struct AppRouteCandidate {
    group: Arc<dyn Proxy>,
    keyword: String,
    source_id: Option<SmolStr>,
}

impl AppRouteCandidate {
    pub fn new(group: Arc<dyn Proxy>, keyword: &str) -> Self {
        Self {
            source_id: None,
            group,
            keyword: keyword.trim().to_lowercase(),
        }
    }

    #[must_use]
    pub fn with_source_id(mut self, id: Option<SmolStr>) -> Self {
        self.source_id = id;
        self
    }

    fn declared_prefix(&self) -> Option<&str> {
        self.group
            .app_route_source_options()?
            .name_prefix
            .as_deref()
    }

    fn namespace(&self) -> Option<(&str, &str)> {
        if self.declared_prefix() == Some("") {
            return None;
        }
        meow_common::adapter::flclash_namespace(self.group.name())
    }

    fn allows_literal_names(&self) -> bool {
        self.source_id.is_some() || self.declared_prefix() == Some("")
    }

    fn source(&self) -> Option<&str> {
        self.source_id
            .as_deref()
            .or_else(|| self.namespace().map(|(id, _)| id))
    }

    fn matches(&self, proxy: &dyn Proxy) -> bool {
        match proxy.adapter_type() {
            AdapterType::AppRoute
            | AdapterType::Compatible
            | AdapterType::Reject
            | AdapterType::RejectDrop
            | AdapterType::Pass
            | AdapterType::PassRule => false,
            AdapterType::Direct => self.keyword.is_empty(),
            _ => {
                let name = proxy.name();
                let prefix = self.namespace().map_or("", |(_, prefix)| prefix);
                let original = name.strip_prefix(prefix).unwrap_or(name);
                self.keyword.is_empty() || original.to_lowercase().contains(&self.keyword)
            }
        }
    }

    fn key(&self, policy: &ProbePolicy, inherited_timeout: Duration, path: &Path) -> ProbeKey {
        ProbeKey {
            source: self.source().map(Into::into),
            candidate: self.group.name().into(),
            url: Arc::clone(&policy.url),
            expected: Arc::clone(&policy.expected),
            timeout: policy
                .timeout_ms
                .map_or(inherited_timeout, Duration::from_millis)
                .min(Duration::from_millis(MAX_DELAY_TEST_TIMEOUT_MS)),
            path: path.key(),
        }
    }

    fn same_source(&self, other: &Self) -> bool {
        self.source() == other.source()
            && self.namespace() == other.namespace()
            && self.group.name() == other.group.name()
            && self.keyword == other.keyword
    }
}

struct ProbePolicy {
    url: Arc<str>,
    expected: Arc<str>,
    timeout_ms: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct ProbeKey {
    source: Option<SmolStr>,
    candidate: SmolStr,
    url: Arc<str>,
    expected: Arc<str>,
    timeout: Duration,
    path: Vec<PathKey>,
}

impl ProbeKey {
    fn stable(&self) -> Option<Self> {
        let path = self
            .path
            .iter()
            .map(PathKey::stable)
            .collect::<Option<_>>()?;
        Some(Self {
            path,
            ..self.clone()
        })
    }
}

#[derive(Clone, Copy, Default)]
struct Observation {
    delay: Option<u16>,
    timeouts: u8,
    excluded: bool,
}

impl Observation {
    fn record(&mut self, result: &std::result::Result<u16, UrlTestError>) {
        // Unknown nodes are eligible. Only three consecutive timeouts
        // exclude a node, and only a successful probe revives it.
        const FAILURE_LIMIT: u8 = 3;
        match result {
            Ok(delay) => {
                *self = Self {
                    delay: Some(*delay),
                    ..Self::default()
                }
            }
            Err(UrlTestError::Timeout) => {
                self.timeouts = self.timeouts.saturating_add(1).min(FAILURE_LIMIT);
                self.excluded |= self.timeouts == FAILURE_LIMIT;
            }
            Err(UrlTestError::Transport(_)) => self.timeouts = 0,
        }
    }
}

#[derive(Default)]
struct Observations {
    inherited_timeout: Option<Duration>,
    entries: HashMap<ProbeKey, Observation>,
}

struct RoutingContext {
    registry: Weak<RegistryCell>,
    default_timeout: Duration,
}

/// State staged for the next routing generation before publication.
pub struct AppRouteHandoff(Observations);

pub struct AppRouteGroup {
    name: SmolStr,
    transport_scope: usize,
    candidates: Vec<AppRouteCandidate>,
    policies: Vec<ProbePolicy>,
    probe_timeout: Option<Duration>,
    reject: Arc<dyn Proxy>,
    active: AtomicUsize,
    observations: RwLock<Arc<Observations>>,
    context: OnceLock<RoutingContext>,
    health: ProxyHealth,
    display: GroupDisplay,
    test_url: String,
    expected_status: String,
    usage: UsageTracker,
}

impl AppRouteGroup {
    pub fn new(
        name: &str,
        candidates: Vec<AppRouteCandidate>,
        reject: Arc<dyn Proxy>,
        test_url: String,
        expected_status: String,
        display: GroupDisplay,
    ) -> Self {
        static NEXT_SCOPE: AtomicUsize = AtomicUsize::new(1);
        let policies = candidates
            .iter()
            .map(|candidate| {
                let native = candidate.group.app_route_source_options();
                ProbePolicy {
                    url: native
                        .and_then(|options| options.probe_url.as_deref())
                        .unwrap_or(&test_url)
                        .into(),
                    expected: native
                        .and_then(|options| options.expected_status.as_deref())
                        .unwrap_or(&expected_status)
                        .into(),
                    timeout_ms: native.and_then(|options| options.timeout_ms),
                }
            })
            .collect();
        Self {
            name: name.into(),
            transport_scope: NEXT_SCOPE.fetch_add(1, Ordering::Relaxed),
            candidates,
            policies,
            probe_timeout: None,
            reject,
            active: AtomicUsize::new(0),
            observations: RwLock::new(Arc::default()),
            context: OnceLock::new(),
            health: ProxyHealth::new(),
            display,
            test_url,
            expected_status,
            usage: UsageTracker::new(),
        }
    }

    #[must_use]
    pub fn with_probe_timeout(mut self, timeout_ms: Option<u64>) -> Self {
        self.probe_timeout =
            timeout_ms.map(|ms| Duration::from_millis(ms.min(MAX_DELAY_TEST_TIMEOUT_MS)));
        self
    }

    pub fn validate_sources(
        &self,
        registry: &HashMap<SmolStr, Arc<dyn Proxy>>,
        qualified_group: Option<&str>,
    ) -> std::result::Result<(), String> {
        let qualified_group = qualified_group.or_else(|| {
            self.candidates
                .iter()
                .find(|candidate| candidate.namespace().is_some())
                .map(|candidate| candidate.group.name())
        });
        for candidate in &self.candidates {
            if let Some(qualified) = qualified_group {
                if candidate.namespace().is_none() && candidate.allows_literal_names() {
                    return Err(format!(
                        "app-route '{}', source '{}': literal source conflicts with qualified group '{qualified}'",
                        self.name,
                        candidate.group.name()
                    ));
                }
            }
            Graph::capture(candidate, Some(registry)).map_err(|error| {
                format!(
                    "app-route '{}', source '{}': {error}",
                    self.name,
                    candidate.group.name()
                )
            })?;
        }
        Ok(())
    }

    pub fn bind_generation(&self, registry: &ProxyRegistry, default_timeout: Duration) {
        let _ = self.context.set(RoutingContext {
            registry: registry.downgrade(),
            default_timeout: self.probe_timeout.unwrap_or(default_timeout),
        });
    }

    fn default_timeout(&self) -> Duration {
        self.context
            .get()
            .map(|context| context.default_timeout)
            .or(self.probe_timeout)
            .unwrap_or(Duration::from_millis(DEFAULT_DELAY_TEST_TIMEOUT_MS))
    }

    fn registry_snapshot(&self) -> std::result::Result<Option<ProxySnapshot>, RouteReason> {
        match self.context.get() {
            Some(context) => context
                .registry
                .upgrade()
                .and_then(|cell| cell.snapshot())
                .map(Some)
                .ok_or(RouteReason::Unhealthy),
            None => Ok(None),
        }
    }

    pub fn snapshot(&self, metadata: &Metadata) -> AppRouteSnapshot {
        match self.pick(metadata, false) {
            Ok((source, path)) => AppRouteSnapshot {
                selected_group: Some(self.candidates[source].group.name().to_owned()),
                selected_node: Some(path.exit().name().to_owned()),
                reason: RouteReason::Selected,
            },
            Err(reason) => AppRouteSnapshot {
                selected_group: None,
                selected_node: None,
                reason,
            },
        }
    }

    fn pick(
        &self,
        metadata: &Metadata,
        touch: bool,
    ) -> std::result::Result<(usize, Path), RouteReason> {
        if touch {
            self.usage.touch_user_traffic(metadata);
        }
        let start = self.active.load(Ordering::Relaxed);
        let health = Arc::clone(&self.observations.read());
        let inherited_timeout = health
            .inherited_timeout
            .unwrap_or_else(|| self.default_timeout());
        let registry = self.registry_snapshot()?;
        let mut matched = false;
        for offset in 0..self.candidates.len() {
            let index = (start + offset) % self.candidates.len();
            let candidate = &self.candidates[index];
            let graph = match Graph::capture(candidate, registry.as_deref()) {
                Ok(graph) => graph,
                Err(error) => {
                    tracing::debug!(route = %self.name, source = candidate.group.name(), %error, "app-route source is unavailable");
                    matched = true;
                    continue;
                }
            };
            let mut search = Search::new(
                &graph,
                candidate,
                &self.policies[index],
                inherited_timeout,
                &health.entries,
                self.transport_scope,
            );
            if let Some(path) = search.select(metadata) {
                if touch {
                    let _ = self.active.compare_exchange(
                        start,
                        index,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                    path.record_use(metadata);
                }
                return Ok((index, path));
            }
            matched |= search.matched;
        }
        Err(if matched {
            RouteReason::Unhealthy
        } else {
            RouteReason::NoMatch
        })
    }

    fn bind(&self, metadata: &Metadata) -> BoundRoute {
        let path = self.pick(metadata, !metadata.is_internal()).map_or_else(
            |_| {
                Path::leaf(
                    Arc::clone(&self.reject),
                    self.transport_scope,
                    metadata.is_internal(),
                )
            },
            |(_, path)| path,
        );
        let mut chain = path.chain(metadata.network);
        chain.push(Arc::from(self.name()));
        BoundRoute {
            name: self.name.clone(),
            path,
            chain,
        }
    }

    fn bind_udp(&self, metadata: &Metadata) -> Arc<BoundRoute> {
        if super::dns_pick_outside_payload_lease() {
            return Arc::new(self.bind(metadata));
        }
        let key = std::ptr::from_ref(self) as usize;
        if let Ok(Some(bound)) =
            super::UDP_FRONT_LEASE.try_with(|lease| lease.borrow().app_routes.get(&key).cloned())
        {
            return bound;
        }
        let bound = Arc::new(self.bind(metadata));
        let _ = super::UDP_FRONT_LEASE.try_with(|lease| {
            lease
                .borrow_mut()
                .app_routes
                .insert(key, Arc::clone(&bound));
        });
        bound
    }

    fn probe_targets(
        &self,
        override_policy: Option<&ProbePolicy>,
        inherited_timeout: Duration,
    ) -> HashMap<ProbeKey, Path> {
        let mut targets = HashMap::new();
        let Ok(registry) = self.registry_snapshot() else {
            return targets;
        };
        let empty = HashMap::new();
        for (candidate, policy) in self.candidates.iter().zip(&self.policies) {
            let policy = override_policy.unwrap_or(policy);
            let Ok(graph) = Graph::capture(candidate, registry.as_deref()) else {
                continue;
            };
            let Some(metadata) = health::probe_metadata(&policy.url) else {
                continue;
            };
            let mut search = Search::new(
                &graph,
                candidate,
                policy,
                inherited_timeout,
                &empty,
                self.transport_scope,
            );
            for path in search.probes(&metadata) {
                targets.insert(candidate.key(policy, inherited_timeout, &path), path);
            }
        }
        targets
    }

    /// Run the application route's probes without updating native node or group health.
    pub async fn probe(&self, default_timeout: Duration) -> (usize, usize) {
        let default_timeout = self.probe_timeout.unwrap_or(default_timeout);
        let targets = self.probe_targets(None, default_timeout);
        let previous = Arc::clone(&self.observations.read());
        let observations = Self::run_probes(targets).collect::<Vec<_>>().await;
        let mut next = HashMap::with_capacity(observations.len());
        let mut accepted = 0;
        for (key, _, result) in observations {
            let mut entry = previous.entries.get(&key).copied().unwrap_or_default();
            entry.record(&result);
            accepted += usize::from(result.is_ok());
            next.insert(key, entry);
        }
        let total = next.len();
        *self.observations.write() = Arc::new(Observations {
            inherited_timeout: Some(default_timeout),
            entries: next,
        });
        (accepted, total)
    }

    /// A controller-requested delay check reports its own results. Custom
    /// policies never replace the route's configured eligibility history.
    pub async fn probe_preview(
        &self,
        url: &str,
        expected: Option<&str>,
        timeout: Duration,
    ) -> std::collections::BTreeMap<String, u16> {
        let policy = ProbePolicy {
            url: url.into(),
            expected: expected.unwrap_or_default().into(),
            timeout_ms: None,
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let mut probes =
            std::pin::pin!(Self::run_probes(self.probe_targets(Some(&policy), timeout)));
        let mut delays = std::collections::BTreeMap::new();
        while let Ok(Some((_, name, result))) =
            tokio::time::timeout_at(deadline, probes.next()).await
        {
            if let Ok(delay) = result {
                delays.insert(name, delay);
            }
        }
        delays
    }

    fn run_probes(
        targets: HashMap<ProbeKey, Path>,
    ) -> impl futures::Stream<Item = (ProbeKey, String, std::result::Result<u16, UrlTestError>)>
    {
        stream::iter(targets)
            .map(|(key, path)| async move {
                let adapter = BoundRoute {
                    name: path.exit().name().into(),
                    path,
                    chain: Vec::new(),
                };
                let expected = (!key.expected.is_empty()).then_some(key.expected.as_ref());
                let result =
                    health::isolated_url_test(&adapter, &key.url, expected, key.timeout).await;
                (key, adapter.name.to_string(), result)
            })
            .buffer_unordered(health::PROVIDER_HEALTHCHECK_CONCURRENCY)
    }

    /// Stage matching results while the routing table remains readable.
    pub fn prepare_handoff(&self, prior: &Self) -> AppRouteHandoff {
        let previous = Arc::clone(&prior.observations.read());
        let before = prior.default_timeout();
        let after = self.default_timeout();
        let previous_timeout = previous.inherited_timeout.unwrap_or(before);
        // A sweep override carries only while the replacement still inherits the same default.
        let next_timeout = if self.probe_timeout.is_none() && before == after {
            previous_timeout
        } else {
            after
        };
        let mut carry = HashMap::new();
        if !previous.entries.is_empty() {
            let prior_live = prior.probe_targets(None, previous_timeout);
            let stable: HashMap<_, _> = prior_live
                .keys()
                .filter_map(|key| Some((key.stable()?, *previous.entries.get(key)?)))
                .collect();
            for key in self.probe_targets(None, next_timeout).into_keys() {
                if let Some(result) = key.stable().and_then(|key| stable.get(&key)) {
                    carry.insert(key, *result);
                }
            }
        }
        AppRouteHandoff(Observations {
            inherited_timeout: Some(next_timeout),
            entries: carry,
        })
    }

    pub fn install_handoff(&self, prior: &Self, handoff: AppRouteHandoff) {
        if let Some(source) = prior.candidates.get(prior.active.load(Ordering::Relaxed)) {
            if let Some(index) = self
                .candidates
                .iter()
                .position(|next| next.same_source(source))
            {
                self.active.store(index, Ordering::Relaxed);
            }
        }
        *self.observations.write() = Arc::new(handoff.0);
    }
}

pub(super) struct BoundRoute {
    name: SmolStr,
    path: Path,
    chain: Vec<Arc<str>>,
}

#[async_trait]
impl ProxyAdapter for BoundRoute {
    fn name(&self) -> &str {
        &self.name
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::AppRoute
    }
    fn addr(&self) -> &str {
        ""
    }
    fn support_udp(&self) -> bool {
        true
    }
    fn health(&self) -> &ProxyHealth {
        self.path.exit().health()
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        self.path.dial_tcp(metadata).await
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        self.path.dial_udp(metadata).await
    }

    fn unwrap_proxy(&self, _metadata: &Metadata, _touch: bool) -> Option<Arc<dyn Proxy>> {
        Some(Arc::clone(self.path.exit()))
    }

    fn prepared_chain(&self) -> Option<&[Arc<str>]> {
        Some(&self.chain)
    }
}

#[async_trait]
impl ProxyAdapter for AppRouteGroup {
    fn name(&self) -> &str {
        &self.name
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::AppRoute
    }
    fn addr(&self) -> &str {
        ""
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }

    fn support_udp(&self) -> bool {
        // Unavailable app routes must dial REJECT instead of skipping their rule.
        true
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let mut metadata = metadata.clone();
        metadata.network = Network::Tcp;
        self.bind(&metadata).dial_tcp(&metadata).await
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        let mut metadata = metadata.clone();
        metadata.network = Network::Udp;
        self.bind_udp(&metadata).dial_udp(&metadata).await
    }

    fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        Some(
            self.pick(metadata, touch && !metadata.is_internal())
                .map_or_else(
                    |_| Arc::clone(&self.reject),
                    |(_, path)| Arc::clone(path.exit()),
                ),
        )
    }

    fn prepare_connection(&self, metadata: &Metadata) -> Option<Arc<dyn ProxyAdapter>> {
        Some(match metadata.network {
            Network::Udp => self.bind_udp(metadata),
            Network::Tcp => Arc::new(self.bind(metadata)),
        })
    }
}

impl Proxy for AppRouteGroup {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn alive(&self) -> bool {
        self.pick(&Metadata::default(), false).is_ok()
    }

    fn alive_for_url(&self, _url: &str) -> bool {
        self.alive()
    }
    fn last_delay(&self) -> u16 {
        self.health.last_delay()
    }
    fn last_delay_for_url(&self, _url: &str) -> u16 {
        self.last_delay()
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.health.delay_history()
    }

    fn members(&self) -> Option<Vec<String>> {
        Some(
            self.candidates
                .iter()
                .map(|source| source.group.name().to_owned())
                .collect(),
        )
    }

    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        Some(
            self.candidates
                .iter()
                .map(|source| Arc::clone(&source.group))
                .collect(),
        )
    }

    fn current(&self) -> Option<String> {
        self.unwrap_proxy(&Metadata::default(), false)
            .map(|node| node.name().to_owned())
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
    fn usage_generation(&self) -> u64 {
        self.usage.generation()
    }
}
