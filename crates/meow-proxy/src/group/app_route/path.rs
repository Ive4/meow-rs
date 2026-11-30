use super::super::dialer_proxy::DialerProxyAdapter;
use super::super::load_balance::LoadBalanceGroup;
use super::super::relay;
use super::super::selector::SelectorGroup;
use super::{AppRouteCandidate, Observation, ProbeKey, ProbePolicy};
use async_trait::async_trait;
use meow_common::{
    AdapterType, DelayHistory, MeowError, Metadata, Network, Proxy, ProxyAdapter, ProxyConn,
    ProxyHealth, ProxyPacketConn, Result,
};
use smol_str::SmolStr;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Weak};

const MAX_DEPTH: usize = 64;
const MAX_VISITS: usize = 65_536;

pub(super) fn namespace(name: &str) -> Option<(i64, &str)> {
    let rest = name.strip_prefix("flclash-")?;
    let sign = usize::from(rest.starts_with('-'));
    let end = rest[sign..].find('-')? + sign;
    let digits = &rest[sign..end];
    if !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.starts_with('0') && (sign != 0 || digits.len() != 1))
    {
        return None;
    }
    let id = rest[..end].parse::<i64>().ok()?;
    Some((id, &name[..8 + end + 1]))
}

fn builtin(proxy: &dyn Proxy) -> bool {
    matches!(
        (proxy.name(), proxy.adapter_type()),
        ("DIRECT", AdapterType::Direct)
            | ("COMPATIBLE", AdapterType::Compatible)
            | ("REJECT", AdapterType::Reject)
            | ("REJECT-DROP", AdapterType::RejectDrop)
            | ("PASS", AdapterType::Pass)
            | ("PASS-RULE", AdapterType::PassRule)
    )
}

fn selectable(kind: AdapterType) -> bool {
    matches!(
        kind,
        AdapterType::Selector
            | AdapterType::UrlTest
            | AdapterType::Fallback
            | AdapterType::LoadBalance
    )
}

struct Node {
    proxy: Arc<dyn Proxy>,
    members: Vec<usize>,
    front: Option<(SmolStr, usize)>,
}

/// Captures each live group once. Ownership is checked on every reachable
/// edge, including members that a manual selection or keyword skips.
#[derive(Default)]
pub(super) struct Graph {
    nodes: Vec<Node>,
}

impl Graph {
    pub(super) fn capture(
        candidate: &AppRouteCandidate,
        registry: Option<&HashMap<SmolStr, Arc<dyn Proxy>>>,
    ) -> std::result::Result<Self, String> {
        let mut graph = Self::default();
        let mut visit = Capture {
            owner: namespace(candidate.group.name()).map(|(id, _)| id),
            registry,
            seen: HashMap::new(),
            remaining: MAX_VISITS,
        };
        if let (Some(owner), Some(declared)) = (visit.owner, candidate.source_id) {
            if owner != declared {
                return Err(format!(
                    "declared source {declared} disagrees with namespace {owner}"
                ));
            }
        }
        visit.read(&mut graph, &candidate.group, MAX_DEPTH)?;
        Ok(graph)
    }
}

struct Capture<'a> {
    owner: Option<i64>,
    registry: Option<&'a HashMap<SmolStr, Arc<dyn Proxy>>>,
    seen: HashMap<*const (), Option<usize>>,
    remaining: usize,
}

impl Capture<'_> {
    fn check_name(&self, kind: &str, name: &str) -> std::result::Result<(), String> {
        if namespace(name).map(|(id, _)| id) == self.owner {
            Ok(())
        } else {
            Err(format!("foreign {kind} '{name}'"))
        }
    }

    fn read(
        &mut self,
        graph: &mut Graph,
        proxy: &Arc<dyn Proxy>,
        depth: usize,
    ) -> std::result::Result<usize, String> {
        if depth == 0 || self.remaining == 0 {
            return Err("source graph exceeds traversal limits".into());
        }
        self.remaining -= 1;
        let ptr = Arc::as_ptr(proxy).cast::<()>();
        if let Some(index) = self.seen.get(&ptr) {
            return index.ok_or_else(|| format!("cycle through '{}'", proxy.name()));
        }
        if proxy.adapter_type() == AdapterType::AppRoute {
            return Err(format!("nested application route '{}'", proxy.name()));
        }
        if !builtin(proxy.as_ref()) {
            self.check_name("outbound", proxy.name())?;
        }
        if let Some(provider) = proxy
            .app_route_node()
            .and_then(|node| node.provider.as_deref())
        {
            self.check_name("provider", provider)?;
        }
        if let Some(options) = proxy.app_route_source_options() {
            let prefix = namespace(proxy.name()).map_or("", |(_, prefix)| prefix);
            if !options.name_prefix.is_empty() && options.name_prefix.as_ref() != prefix {
                return Err(format!("foreign source-name-prefix on '{}'", proxy.name()));
            }
            for provider in &options.providers {
                self.check_name("provider", provider)?;
            }
        }

        let index = graph.nodes.len();
        self.seen.insert(ptr, None);
        graph.nodes.push(Node {
            proxy: Arc::clone(proxy),
            members: Vec::new(),
            front: None,
        });
        let members = proxy
            .member_proxies()
            .unwrap_or_default()
            .iter()
            .map(|member| self.read(graph, member, depth - 1))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let front = if let Some((name, resolved)) = proxy.app_route_dialer() {
            let target = match self.registry {
                Some(map) => map.get(name).cloned(),
                None => resolved,
            }
            .ok_or_else(|| format!("unresolved dialer '{name}' on '{}'", proxy.name()))?;
            Some((name.into(), self.read(graph, &target, depth - 1)?))
        } else {
            None
        };
        graph.nodes[index].members = members;
        graph.nodes[index].front = front;
        self.seen.insert(ptr, Some(index));
        Ok(index)
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum PathKey {
    Node(SmolStr, NodeIdentity),
    Front(SmolStr),
    EndFront,
}

impl PathKey {
    pub(super) fn stable(&self) -> Option<Self> {
        match self {
            Self::Node(_, NodeIdentity::Instance(_)) => None,
            Self::Node(name, NodeIdentity::Parsed(provider, digest, _)) => Some(Self::Node(
                name.clone(),
                NodeIdentity::Parsed(provider.clone(), *digest, 0),
            )),
            _ => Some(self.clone()),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum NodeIdentity {
    Parsed(Option<SmolStr>, [u8; 32], usize),
    Builtin(AdapterType),
    Instance(Instance),
}

#[derive(Clone)]
pub(super) struct Instance(Weak<dyn Proxy>);

impl PartialEq for Instance {
    fn eq(&self, other: &Self) -> bool {
        Weak::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Instance {}

impl Hash for Instance {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_ptr().cast::<()>().hash(state);
    }
}

struct Leg {
    proxy: Arc<dyn Proxy>,
    front: Option<(SmolStr, Arc<BoundFront>)>,
}

pub(super) struct Path {
    legs: Vec<Leg>,
    groups: Vec<Arc<dyn Proxy>>,
    transport_scope: usize,
    probe: bool,
}

impl Path {
    pub(super) fn leaf(proxy: Arc<dyn Proxy>, transport_scope: usize, probe: bool) -> Self {
        Self {
            legs: vec![Leg { proxy, front: None }],
            groups: Vec::new(),
            transport_scope,
            probe,
        }
    }

    pub(super) fn exit(&self) -> &Arc<dyn Proxy> {
        &self
            .legs
            .iter()
            .rfind(|leg| !relay::is_transparent_hop(&leg.proxy))
            .unwrap_or(&self.legs[0])
            .proxy
    }

    fn udp_leg(&self) -> Option<&Leg> {
        let mut legs = self
            .legs
            .iter()
            .filter(|leg| !relay::is_transparent_hop(&leg.proxy));
        let exit = legs.next().unwrap_or(&self.legs[0]);
        legs.next().is_none().then_some(exit)
    }

    fn supports_udp(&self) -> bool {
        self.groups.iter().all(|group| {
            !group
                .app_route_source_options()
                .is_some_and(|opts| opts.disable_udp)
        }) && self
            .udp_leg()
            .is_some_and(|leg| BOUND_DIAL.sync_scope(leg.scope(false), || leg.proxy.support_udp()))
    }

    pub(super) async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let first = &self.legs[0];
        let bound = first.transport(self.transport_scope, self.probe)?;
        BOUND_DIAL
            .scope(first.scope(self.probe), async {
                if self.legs.len() == 1 {
                    bound
                        .as_deref()
                        .unwrap_or(first.proxy.as_ref())
                        .dial_tcp(metadata)
                        .await
                } else {
                    let hops: Vec<_> = self.legs.iter().map(|leg| Arc::clone(&leg.proxy)).collect();
                    relay::dial_resolved_tcp(&hops, bound.as_deref(), metadata, None).await
                }
            })
            .await
    }

    pub(super) async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        let leg = self.udp_leg().ok_or(MeowError::UdpNotSupported)?;
        let bound = leg.transport(self.transport_scope, self.probe)?;
        let adapter = bound.as_deref().unwrap_or(leg.proxy.as_ref());
        BOUND_DIAL
            .scope(leg.scope(self.probe), adapter.dial_udp(metadata))
            .await
    }

    fn transport_key(&self, key: &mut Vec<usize>) {
        key.push(self.legs.len());
        for leg in &self.legs {
            key.push(Arc::as_ptr(&leg.proxy).cast::<()>() as usize);
            if let Some((_, front)) = &leg.front {
                front.0.transport_key(key);
            } else {
                key.push(0);
            }
        }
    }

    fn key_parts(&self, parts: &mut Vec<PathKey>) {
        for leg in &self.legs {
            let proxy = &leg.proxy;
            let id = if let Some(node) = proxy.app_route_node() {
                NodeIdentity::Parsed(node.provider.clone(), node.digest, node.incarnation())
            } else if builtin(proxy.as_ref()) {
                NodeIdentity::Builtin(proxy.adapter_type())
            } else {
                NodeIdentity::Instance(Instance(Arc::downgrade(proxy)))
            };
            parts.push(PathKey::Node(proxy.name().into(), id));
            if let Some((name, front)) = &leg.front {
                parts.push(PathKey::Front(name.clone()));
                front.0.key_parts(parts);
                parts.push(PathKey::EndFront);
            }
        }
    }

    pub(super) fn key(&self) -> Vec<PathKey> {
        let mut parts = Vec::new();
        self.key_parts(&mut parts);
        parts
    }

    pub(super) fn record_use(&self, metadata: &Metadata) {
        if metadata.is_internal() {
            return;
        }
        for group in &self.groups {
            group.record_use(metadata);
            if let Some(balance) = balance(group.as_ref()) {
                balance.advance_app_route();
            }
        }
        let leg = if metadata.network == Network::Udp {
            self.udp_leg()
        } else {
            self.legs.first()
        };
        if let Some((_, front)) = leg.and_then(|leg| leg.front.as_ref()) {
            front.0.record_use(metadata);
        }
    }

    pub(super) fn chain(&self, network: Network) -> Vec<Arc<str>> {
        let mut chain = vec![Arc::from(self.exit().name())];
        if network != Network::Udp {
            chain.extend(
                self.legs
                    .iter()
                    .rev()
                    .filter(|leg| !Arc::ptr_eq(&leg.proxy, self.exit()))
                    .map(|leg| Arc::from(leg.proxy.name())),
            );
        }
        let leg = if network == Network::Udp {
            self.udp_leg()
        } else {
            self.legs.first()
        };
        if let Some((_, front)) = leg.and_then(|leg| leg.front.as_ref()) {
            chain.extend(front.0.chain(network));
        }
        chain.extend(self.groups.iter().map(|group| Arc::from(group.name())));
        chain
    }
}

impl Leg {
    fn transport(&self, scope: usize, probe: bool) -> Result<Option<Arc<dyn ProxyAdapter>>> {
        let Some((_, front)) = &self.front else {
            return Ok(None);
        };
        let mut identity = vec![scope, usize::from(probe)];
        front.0.transport_key(&mut identity);
        self.proxy
            .app_route_transport(Arc::clone(front) as Arc<dyn Proxy>, &identity, probe)
    }

    fn scope(&self, probe: bool) -> DialScope {
        let front = self
            .front
            .as_ref()
            .map(|(name, front)| (name.clone(), Arc::clone(front) as Arc<dyn Proxy>));
        DialScope { front, probe }
    }
}

struct DialScope {
    front: Option<(SmolStr, Arc<dyn Proxy>)>,
    probe: bool,
}

tokio::task_local! {
    static BOUND_DIAL: DialScope;
}

pub(crate) fn bound_front(name: &str) -> Option<Option<Arc<dyn Proxy>>> {
    BOUND_DIAL
        .try_with(|scope| {
            scope
                .front
                .as_ref()
                .filter(|(key, _)| key == name)
                .map(|(_, front)| Arc::clone(front))
        })
        .ok()
}

pub(crate) fn dial_is_bound() -> bool {
    BOUND_DIAL.try_with(|_| ()).is_ok()
}

pub(crate) fn probing() -> bool {
    BOUND_DIAL.try_with(|scope| scope.probe).unwrap_or(false)
}

/// A named dialer sees a frozen front, so its stats, capability check and
/// transport all reach the same node even if a provider swaps meanwhile.
struct BoundFront(Path);

#[async_trait]
impl ProxyAdapter for BoundFront {
    fn name(&self) -> &str {
        self.0.exit().name()
    }
    fn adapter_type(&self) -> AdapterType {
        self.0.exit().adapter_type()
    }
    fn addr(&self) -> &str {
        self.0.exit().addr()
    }
    fn support_udp(&self) -> bool {
        self.0.supports_udp()
    }
    fn health(&self) -> &ProxyHealth {
        self.0.exit().health()
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        self.0.dial_tcp(metadata).await
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        self.0.dial_udp(metadata).await
    }
}

impl Proxy for BoundFront {
    fn alive(&self) -> bool {
        true
    }
    fn alive_for_url(&self, _url: &str) -> bool {
        true
    }
    fn last_delay(&self) -> u16 {
        0
    }
    fn last_delay_for_url(&self, _url: &str) -> u16 {
        0
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        Vec::new()
    }
}

fn balance(group: &dyn Proxy) -> Option<&LoadBalanceGroup> {
    group.as_any()?.downcast_ref()
}

struct Pick {
    path: Path,
    delay: Option<u16>,
}

pub(super) struct Search<'a> {
    graph: &'a Graph,
    candidate: &'a AppRouteCandidate,
    policy: &'a Arc<ProbePolicy>,
    health: &'a HashMap<ProbeKey, Observation>,
    remaining: usize,
    transport_scope: usize,
    pub(super) matched: bool,
}

impl<'a> Search<'a> {
    pub(super) fn new(
        graph: &'a Graph,
        candidate: &'a AppRouteCandidate,
        policy: &'a Arc<ProbePolicy>,
        health: &'a HashMap<ProbeKey, Observation>,
        transport_scope: usize,
    ) -> Self {
        Self {
            graph,
            candidate,
            policy,
            health,
            remaining: MAX_VISITS,
            matched: false,
            transport_scope,
        }
    }

    pub(super) fn select(&mut self, metadata: &Metadata) -> Option<Path> {
        self.choose(0, metadata, true, MAX_DEPTH)
            .map(|pick| pick.path)
    }

    fn choose(
        &mut self,
        index: usize,
        metadata: &Metadata,
        exit: bool,
        depth: usize,
    ) -> Option<Pick> {
        if depth == 0 || self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let node = &self.graph.nodes[index];
        if selectable(node.proxy.adapter_type()) {
            return self.group(index, metadata, exit, depth - 1);
        }
        let path = self.path(index, metadata, depth - 1)?;
        if exit {
            if !self.candidate.matches(path.exit().as_ref()) {
                return None;
            }
            self.matched = true;
            if metadata.network == Network::Udp && !path.supports_udp() {
                return None;
            }
            let health = if self.health.is_empty() {
                None
            } else {
                self.health.get(&self.candidate.key(self.policy, &path))
            };
            if health.is_some_and(|state| state.excluded) {
                return None;
            }
            return Some(Pick {
                path,
                delay: health.and_then(|state| state.delay),
            });
        }
        Some(Pick { path, delay: None })
    }

    fn group(
        &mut self,
        index: usize,
        metadata: &Metadata,
        exit: bool,
        depth: usize,
    ) -> Option<Pick> {
        let node = &self.graph.nodes[index];
        let group = Arc::clone(&node.proxy);
        let kind = group.adapter_type();
        let fixed = if kind == AdapterType::Selector {
            group
                .as_any()
                .and_then(|any| any.downcast_ref::<SelectorGroup>())
                .and_then(SelectorGroup::selected_name)
        } else {
            group
                .selection()
                .and_then(meow_common::ProxySelection::fixed)
                .map(SmolStr::from)
        };
        let mut preferred = fixed.and_then(|name| {
            node.members
                .iter()
                .position(|&i| self.graph.nodes[i].proxy.name() == name)
        });
        let manual = kind == AdapterType::Selector && (!exit || self.candidate.keyword.is_empty());
        if manual && !node.members.is_empty() {
            preferred = Some(preferred.unwrap_or(0));
        }
        let mut picked =
            preferred.and_then(|pos| self.choose(node.members[pos], metadata, exit, depth));
        if picked.is_none() && !manual {
            let candidates = node
                .members
                .iter()
                .enumerate()
                .filter_map(|(pos, &member)| {
                    (Some(pos) != preferred)
                        .then(|| self.choose(member, metadata, exit, depth))
                        .flatten()
                });
            picked = match kind {
                AdapterType::LoadBalance => {
                    let candidates: Vec<_> = candidates.collect();
                    let position = balance(group.as_ref())
                        .and_then(|group| {
                            group.pick_index(metadata, false, candidates.len(), |_| true)
                        })
                        .unwrap_or(0);
                    candidates.into_iter().nth(position)
                }
                AdapterType::UrlTest => {
                    candidates.min_by_key(|pick| pick.delay.unwrap_or(u16::MAX))
                }
                _ => candidates.take(1).next(),
            };
        }
        let mut picked = picked?;
        if exit
            && metadata.network == Network::Udp
            && group
                .app_route_source_options()
                .is_some_and(|options| options.disable_udp)
        {
            return None;
        }
        picked.path.groups.push(group);
        Some(picked)
    }

    fn path(&mut self, index: usize, metadata: &Metadata, depth: usize) -> Option<Path> {
        let node = &self.graph.nodes[index];
        if node.proxy.adapter_type() == AdapterType::Relay {
            let mut legs = Vec::new();
            let mut groups = Vec::new();
            for &member in &node.members {
                let pick = self.choose(member, metadata, false, depth)?;
                legs.extend(pick.path.legs);
                groups.extend(pick.path.groups);
            }
            if legs.len() < 2
                || legs.iter().any(|leg| {
                    leg.proxy.addr().is_empty() && !relay::is_transparent_hop(&leg.proxy)
                })
            {
                return None;
            }
            groups.push(Arc::clone(&node.proxy));
            return Some(Path {
                legs,
                groups,
                transport_scope: self.transport_scope,
                probe: metadata.is_internal(),
            });
        }
        if !node.proxy.app_route_available()
            || matches!(
                node.proxy.adapter_type(),
                AdapterType::Reject
                    | AdapterType::RejectDrop
                    | AdapterType::Pass
                    | AdapterType::PassRule
            )
        {
            if self.candidate.matches(node.proxy.as_ref()) {
                self.matched = true;
            }
            return None;
        }
        let mut path = Path::leaf(
            Arc::clone(&node.proxy),
            self.transport_scope,
            metadata.is_internal(),
        );
        if let Some((name, front)) = &node.front {
            let front_meta = if node
                .proxy
                .as_any()
                .is_some_and(<dyn std::any::Any>::is::<DialerProxyAdapter>)
            {
                metadata.clone()
            } else {
                relay::metadata_for_proxy(&node.proxy, metadata.is_internal())
            };
            let picked = self.choose(*front, &front_meta, false, depth)?;
            path.legs[0].front = Some((name.clone(), Arc::new(BoundFront(picked.path))));
        }
        Some(path)
    }

    pub(super) fn probes(&mut self, metadata: &Metadata) -> Vec<Path> {
        let mut found = Vec::new();
        let mut seen = HashSet::new();
        let mut pending = vec![(0, MAX_DEPTH)];
        while let Some((index, depth)) = pending.pop() {
            if depth == 0 || !seen.insert(index) {
                continue;
            }
            let node = &self.graph.nodes[index];
            if selectable(node.proxy.adapter_type()) {
                if node.proxy.adapter_type() == AdapterType::Selector
                    && self.candidate.keyword.is_empty()
                {
                    let selected = node
                        .proxy
                        .as_any()
                        .and_then(|any| any.downcast_ref::<SelectorGroup>())
                        .and_then(SelectorGroup::selected_name);
                    let member = selected
                        .and_then(|name| {
                            node.members
                                .iter()
                                .find(|&&i| self.graph.nodes[i].proxy.name() == name)
                        })
                        .or_else(|| node.members.first());
                    pending.extend(member.map(|&i| (i, depth - 1)));
                } else {
                    pending.extend(node.members.iter().rev().map(|&i| (i, depth - 1)));
                }
            } else if let Some(path) = self.path(index, metadata, depth - 1) {
                if path.exit().adapter_type() != AdapterType::Direct
                    && self.candidate.matches(path.exit().as_ref())
                {
                    found.push(path);
                }
            }
        }
        found
    }
}
