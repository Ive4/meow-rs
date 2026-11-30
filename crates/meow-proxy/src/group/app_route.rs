use super::load_balance::LoadBalanceGroup;
use super::{DialAttempt, DialFailureTracker, UsageTracker};
use async_trait::async_trait;
use meow_common::{
    AdapterType, DelayHistory, GroupDisplay, Metadata, Network, Proxy, ProxyAdapter, ProxyConn,
    ProxyHealth, ProxyPacketConn, Result,
};
use parking_lot::Mutex;
use smol_str::SmolStr;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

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
}

impl AppRouteCandidate {
    pub fn new(group: Arc<dyn Proxy>, keyword: &str) -> Self {
        Self {
            group,
            keyword: keyword.trim().to_lowercase(),
        }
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
                let prefix = self
                    .group
                    .app_route_source_options()
                    .map_or("", |options| options.name_prefix.as_ref());
                let original = name.strip_prefix(prefix).unwrap_or(name);
                self.keyword.is_empty() || original.to_lowercase().contains(&self.keyword)
            }
        }
    }

    fn members(&self, group: &dyn Proxy, metadata: &Metadata) -> Option<Vec<Arc<dyn Proxy>>> {
        // A relay is a single dialable chain, so its hops are never candidate exits.
        if !matches!(
            group.adapter_type(),
            AdapterType::Selector
                | AdapterType::UrlTest
                | AdapterType::Fallback
                | AdapterType::LoadBalance
        ) {
            return None;
        }
        if group.adapter_type() == AdapterType::Selector && self.keyword.is_empty() {
            return Some(group.unwrap_proxy(metadata, false).into_iter().collect());
        }
        group.member_proxies()
    }
}

fn preferred_index(
    group: &dyn Proxy,
    members: &[Arc<dyn Proxy>],
    metadata: &Metadata,
) -> Option<usize> {
    let name = match group.adapter_type() {
        AdapterType::Selector | AdapterType::UrlTest => {
            group.unwrap_proxy(metadata, false)?.name().to_owned()
        }
        AdapterType::Fallback => group.selection()?.fixed()?,
        _ => return None,
    };
    members.iter().position(|member| member.name() == name)
}

pub struct AppRouteGroup {
    name: SmolStr,
    candidates: Vec<AppRouteCandidate>,
    reject: Arc<dyn Proxy>,
    active: Mutex<usize>,
    health: ProxyHealth,
    display: GroupDisplay,
    test_url: String,
    expected_status: String,
    usage: UsageTracker,
    dial_failures: DialFailureTracker,
}

type AppRouteExit<'a> = (&'a str, Arc<dyn Proxy>);

impl AppRouteGroup {
    pub fn new(
        name: &str,
        candidates: Vec<AppRouteCandidate>,
        reject: Arc<dyn Proxy>,
        test_url: String,
        expected_status: String,
        display: GroupDisplay,
    ) -> Self {
        Self {
            name: name.into(),
            candidates,
            reject,
            active: Mutex::new(0),
            health: ProxyHealth::new(),
            display,
            test_url,
            expected_status,
            usage: UsageTracker::new(),
            dial_failures: DialFailureTracker::new(),
        }
    }

    pub fn snapshot(&self, metadata: &Metadata) -> AppRouteSnapshot {
        let (exit, reason) = self.pick(metadata, false, metadata.network);
        let (selected_group, selected_node) = exit.map_or((None, None), |(group, node)| {
            (Some(group.to_owned()), Some(node.name().to_owned()))
        });
        AppRouteSnapshot {
            selected_group,
            selected_node,
            reason,
        }
    }

    fn pick(
        &self,
        metadata: &Metadata,
        touch: bool,
        network: Network,
    ) -> (Option<AppRouteExit<'_>>, RouteReason) {
        let mut active = self.active.lock();
        let mut matched = false;
        for offset in 0..self.candidates.len() {
            let index = (*active + offset) % self.candidates.len();
            let candidate = &self.candidates[index];
            let mut search = Search {
                candidate,
                metadata,
                network,
                matched: false,
                memo: HashMap::new(),
            };
            if let Some(plan) = search.plan(&candidate.group, MAX_GROUP_DEPTH) {
                let leaf = plan.resolve(metadata, touch);
                if touch {
                    *active = index;
                }
                return (Some((candidate.group.name(), leaf)), RouteReason::Selected);
            }
            matched |= search.matched;
        }
        (
            None,
            if matched {
                RouteReason::Unhealthy
            } else {
                RouteReason::NoMatch
            },
        )
    }

    fn dial_member(&self, metadata: &Metadata, network: Network) -> Arc<dyn Proxy> {
        self.usage.touch_user_traffic(metadata);
        self.pick(metadata, true, network)
            .0
            .map_or_else(|| Arc::clone(&self.reject), |(_, member)| member)
    }

    fn probe_members(&self) -> Vec<Arc<dyn Proxy>> {
        let mut probes = Vec::new();
        let mut emitted = HashSet::new();
        let metadata = Metadata::default();
        for candidate in &self.candidates {
            let mut visited = HashSet::new();
            let mut pending = vec![Arc::clone(&candidate.group)];
            while let Some(proxy) = pending.pop() {
                let id = identity(&proxy);
                if let Some(members) = candidate.members(proxy.as_ref(), &metadata) {
                    if visited.insert(id) {
                        pending.extend(members.into_iter().rev());
                    }
                } else if proxy.adapter_type() != AdapterType::Direct
                    && candidate.matches(proxy.as_ref())
                    && emitted.insert(id)
                {
                    probes.push(proxy);
                }
            }
        }
        probes
    }
}

// Group declarations are checked for cycles, but their references can form
// arbitrarily deep or shared graphs even when the YAML document is shallow.
const MAX_GROUP_DEPTH: usize = 64;

fn identity(proxy: &Arc<dyn Proxy>) -> *const () {
    Arc::as_ptr(proxy).cast::<()>()
}

struct Search<'a> {
    candidate: &'a AppRouteCandidate,
    metadata: &'a Metadata,
    network: Network,
    matched: bool,
    memo: HashMap<(*const (), usize), Option<Rc<Plan>>>,
}

enum Plan {
    Leaf(Arc<dyn Proxy>),
    Branch {
        group: Arc<dyn Proxy>,
        children: Vec<Rc<Plan>>,
    },
}

impl Plan {
    fn resolve(&self, metadata: &Metadata, touch: bool) -> Arc<dyn Proxy> {
        match self {
            Self::Leaf(leaf) => Arc::clone(leaf),
            Self::Branch { group, children } => {
                if touch {
                    group.record_use(metadata);
                }
                let index = group
                    .as_any()
                    .and_then(|any| any.downcast_ref::<LoadBalanceGroup>())
                    .and_then(|balance| {
                        balance.pick_index(metadata, touch, children.len(), |_| true)
                    })
                    .unwrap_or(0);
                children[index].resolve(metadata, touch)
            }
        }
    }
}

impl Search<'_> {
    fn plan(&mut self, proxy: &Arc<dyn Proxy>, depth: usize) -> Option<Rc<Plan>> {
        if depth == 0 {
            return None;
        }
        let key = (identity(proxy), depth);
        if let Some(plan) = self.memo.get(&key) {
            return plan.clone();
        }
        if let Some(members) = self.candidate.members(proxy.as_ref(), self.metadata) {
            let disabled = self.network == Network::Udp
                && proxy
                    .app_route_source_options()
                    .is_some_and(|options| options.disable_udp);
            let plan = self
                .plan_group(proxy, members, depth - 1)
                .filter(|_| !disabled)
                .map(Rc::new);
            // Provider snapshots contain leaves. Only static groups need
            // memoization, and their identity is held by the source graph.
            self.memo.insert(key, plan.clone());
            return plan;
        }
        if !self.candidate.matches(proxy.as_ref()) {
            return None;
        }
        self.matched = true;
        (proxy.alive() && (self.network != Network::Udp || proxy.support_udp()))
            .then(|| Rc::new(Plan::Leaf(Arc::clone(proxy))))
    }

    fn plan_group(
        &mut self,
        group: &Arc<dyn Proxy>,
        mut members: Vec<Arc<dyn Proxy>>,
        depth: usize,
    ) -> Option<Plan> {
        let group_type = group.adapter_type();
        if let Some(index) = (members.len() > 1)
            .then(|| preferred_index(group.as_ref(), &members, self.metadata))
            .flatten()
        {
            let member = members.remove(index);
            if let Some(plan) = self.plan(&member, depth) {
                return Some(Plan::Branch {
                    group: Arc::clone(group),
                    children: vec![plan],
                });
            }
        }

        let plans = members
            .iter()
            .filter_map(|member| self.plan(member, depth).map(|plan| (member, plan)));
        let children: Vec<_> = match group_type {
            AdapterType::LoadBalance => plans.map(|(_, plan)| plan).collect(),
            AdapterType::UrlTest => plans
                .min_by_key(|(proxy, _)| {
                    match proxy.last_delay_for_url(group.test_url().unwrap_or("")) {
                        0 => u16::MAX,
                        delay => delay,
                    }
                })
                .map(|(_, plan)| plan)
                .into_iter()
                .collect(),
            _ => plans.take(1).map(|(_, plan)| plan).collect(),
        };
        (!children.is_empty()).then(|| Plan::Branch {
            group: Arc::clone(group),
            children,
        })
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

    fn support_udp(&self) -> bool {
        // An empty UDP route must reach REJECT instead of skipping the rule.
        true
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let proxy = self.dial_member(metadata, Network::Tcp);
        DialAttempt::new(&self.name, &self.dial_failures, &proxy)
            .run(proxy.dial_tcp(metadata))
            .await
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        let proxy = self.dial_member(metadata, Network::Udp);
        DialAttempt::new(&self.name, &self.dial_failures, &proxy)
            .run(proxy.dial_udp(metadata))
            .await
    }

    fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        Some(
            self.pick(metadata, touch, metadata.network)
                .0
                .map_or_else(|| Arc::clone(&self.reject), |(_, member)| member),
        )
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Proxy for AppRouteGroup {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn alive(&self) -> bool {
        self.health.alive()
            && self
                .pick(&Metadata::default(), false, Network::Tcp)
                .0
                .is_some()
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

    fn health_check_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        Some(self.probe_members())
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
