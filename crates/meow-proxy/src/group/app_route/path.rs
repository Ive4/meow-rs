use super::super::dialer_proxy::DialerProxyAdapter;
use super::super::load_balance::LoadBalanceGroup;
use super::super::relay;
use super::super::selector::SelectorGroup;
use super::{AppRouteCandidate, Observation, ProbeKey, ProbePolicy};
use async_trait::async_trait;
use meow_common::adapter::{flclash_namespace, is_decimal_profile_id};
use meow_common::{
    AdapterType, DelayHistory, MeowError, Metadata, Network, Proxy, ProxyAdapter, ProxyConn,
    ProxyHealth, ProxyPacketConn, Result,
};
use smol_str::SmolStr;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Weak};
use std::time::Duration;

const MAX_DEPTH: usize = 64;
const MAX_VISITS: usize = 65_536;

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
            | AdapterType::Auto
            | AdapterType::Fallback
            | AdapterType::LoadBalance
    )
}

struct Node {
    proxy: Arc<dyn Proxy>,
    members: Vec<usize>,
    front: Option<(SmolStr, usize)>,
    transit_alternatives: bool,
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
        let namespace = candidate.namespace();
        if let Some(declared) = candidate.source_id.as_deref() {
            if !is_decimal_profile_id(declared) {
                return Err(format!("source '{declared}' must be a decimal profile ID"));
            }
            if let Some((owner, _)) = namespace.filter(|(owner, _)| *owner != declared) {
                return Err(format!(
                    "declared source {declared} disagrees with namespace {owner}"
                ));
            }
        }
        let mut graph = Self::default();
        let mut visit = Capture {
            prefix: namespace.map(|(_, prefix)| prefix),
            literal_names: candidate.allows_literal_names(),
            registry,
            seen: HashMap::new(),
            remaining: MAX_VISITS,
        };
        visit.read(&mut graph, &candidate.group, MAX_DEPTH)?;
        Ok(graph)
    }
}

struct Capture<'a> {
    prefix: Option<&'a str>,
    literal_names: bool,
    registry: Option<&'a HashMap<SmolStr, Arc<dyn Proxy>>>,
    seen: HashMap<*const (), Option<usize>>,
    remaining: usize,
}

impl Capture<'_> {
    fn check_name(&self, kind: &str, name: &str) -> std::result::Result<(), String> {
        let owned = match self.prefix {
            Some(prefix) => name.starts_with(prefix),
            None => self.literal_names || flclash_namespace(name).is_none(),
        };
        if owned {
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
            if options
                .name_prefix
                .as_deref()
                .is_some_and(|prefix| prefix != self.prefix.unwrap_or_default())
            {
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
            transit_alternatives: false,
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
        let transit_alternatives = match proxy.adapter_type() {
            AdapterType::Fallback => true,
            AdapterType::Selector | AdapterType::Relay => {
                members.iter().any(|&i| graph.nodes[i].transit_alternatives)
            }
            _ => false,
        };
        graph.nodes[index].members = members;
        graph.nodes[index].front = front;
        graph.nodes[index].transit_alternatives = transit_alternatives;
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

#[derive(Clone)]
struct Leg {
    proxy: Arc<dyn Proxy>,
    front: Option<(SmolStr, Arc<BoundFront>)>,
}

#[derive(Clone)]
pub(super) struct Path {
    legs: Vec<Leg>,
    groups: Vec<Arc<dyn Proxy>>,
    usable: bool,
    transport_scope: usize,
    probe: bool,
}

impl Path {
    fn empty(transport_scope: usize, probe: bool) -> Self {
        Self {
            legs: Vec::new(),
            groups: Vec::new(),
            usable: true,
            transport_scope,
            probe,
        }
    }

    pub(super) fn leaf(proxy: Arc<dyn Proxy>, transport_scope: usize, probe: bool) -> Self {
        let mut path = Self::empty(transport_scope, probe);
        path.legs.push(Leg { proxy, front: None });
        path
    }

    fn append(&mut self, other: Self) {
        self.legs.extend(other.legs);
        self.groups.extend(other.groups);
        self.usable &= other.usable;
    }

    fn has_proxy_hop(&self) -> bool {
        self.legs
            .iter()
            .any(|leg| !relay::is_transparent_hop(&leg.proxy))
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
        // The entry leg still dials its named front even if its adapter is
        // Direct. Later Direct legs run over the established connection.
        let mut legs = self
            .legs
            .iter()
            .enumerate()
            .filter(|(index, leg)| {
                !relay::is_transparent_hop(&leg.proxy) || (*index == 0 && leg.front.is_some())
            })
            .map(|(_, leg)| leg);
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

type ConsiderPath<'a, 'graph> = dyn FnMut(&mut Search<'graph>, Path) -> Option<Pick> + 'a;

pub(super) struct Search<'a> {
    graph: &'a Graph,
    candidate: &'a AppRouteCandidate,
    policy: &'a ProbePolicy,
    inherited_timeout: Duration,
    health: &'a HashMap<ProbeKey, Observation>,
    remaining: usize,
    transport_scope: usize,
    pub(super) matched: bool,
}

impl<'a> Search<'a> {
    pub(super) fn new(
        graph: &'a Graph,
        candidate: &'a AppRouteCandidate,
        policy: &'a ProbePolicy,
        inherited_timeout: Duration,
        health: &'a HashMap<ProbeKey, Observation>,
        transport_scope: usize,
    ) -> Self {
        Self {
            graph,
            candidate,
            policy,
            inherited_timeout,
            health,
            remaining: MAX_VISITS,
            matched: false,
            transport_scope,
        }
    }

    pub(super) fn select(&mut self, metadata: &Metadata) -> Option<Path> {
        self.visit(0, metadata, true, MAX_DEPTH, &mut |search, path| {
            search.evaluate(metadata, path)
        })
        .map(|pick| pick.path)
    }

    fn evaluate(&mut self, metadata: &Metadata, path: Path) -> Option<Pick> {
        if !self.candidate.matches(path.exit().as_ref()) {
            return None;
        }
        self.matched = true;
        if !path.usable || (metadata.network == Network::Udp && !path.supports_udp()) {
            return None;
        }
        let health = if self.health.is_empty() {
            None
        } else {
            self.health.get(
                &self
                    .candidate
                    .key(self.policy, self.inherited_timeout, &path),
            )
        };
        if health.is_some_and(|state| state.excluded) {
            return None;
        }
        Some(Pick {
            path,
            delay: health.and_then(|state| state.delay),
        })
    }

    fn visit(
        &mut self,
        index: usize,
        metadata: &Metadata,
        exit: bool,
        depth: usize,
        consider: &mut ConsiderPath<'_, 'a>,
    ) -> Option<Pick> {
        if depth == 0 || !self.spend(1) {
            return None;
        }
        let node = &self.graph.nodes[index];
        if selectable(node.proxy.adapter_type()) {
            return self.group(index, metadata, exit, depth - 1, consider);
        }
        if node.proxy.adapter_type() == AdapterType::Relay {
            return self.relay(index, metadata, exit, depth - 1, consider);
        }
        let path = self.leaf(index, metadata, depth - 1);
        consider(self, path)
    }

    fn spend(&mut self, units: usize) -> bool {
        let fits = units <= self.remaining;
        self.remaining = self.remaining.saturating_sub(units);
        fits
    }

    fn copy_relay_path(&mut self, path: &Path) -> Option<Path> {
        self.spend(path.legs.len() + path.groups.len())
            .then(|| path.clone())
    }

    fn group(
        &mut self,
        index: usize,
        metadata: &Metadata,
        exit: bool,
        depth: usize,
        consider: &mut ConsiderPath<'_, 'a>,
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
        // Carrier strategies keep their own destination-based choice.
        let fixed_transit = !exit
            && matches!(
                kind,
                AdapterType::LoadBalance | AdapterType::UrlTest | AdapterType::Auto
            );
        let mut member_path = |search: &mut Self, mut path: Path| {
            path.groups.push(Arc::clone(&group));
            if fixed_transit {
                path.usable.then_some(Pick { path, delay: None })
            } else {
                consider(search, path)
            }
        };
        let mut picked = preferred
            .and_then(|pos| self.visit(node.members[pos], metadata, exit, depth, &mut member_path));
        if picked.is_none() && !manual {
            let candidates = node
                .members
                .iter()
                .enumerate()
                .filter_map(|(pos, &member)| {
                    (Some(pos) != preferred)
                        .then(|| self.visit(member, metadata, exit, depth, &mut member_path))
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
                AdapterType::UrlTest | AdapterType::Auto => {
                    candidates.min_by_key(|pick| pick.delay.unwrap_or(u16::MAX))
                }
                _ => candidates.take(1).next(),
            };
        }
        if fixed_transit {
            picked.and_then(|pick| consider(self, pick.path))
        } else {
            picked
        }
    }

    fn relay(
        &mut self,
        index: usize,
        metadata: &Metadata,
        exit: bool,
        depth: usize,
        consider: &mut ConsiderPath<'_, 'a>,
    ) -> Option<Pick> {
        let node = &self.graph.nodes[index];
        let mut complete = |search: &mut Self, mut path: Path| {
            path.usable &= path.legs.len() >= 2
                && path.legs.iter().all(|leg| {
                    !leg.proxy.addr().is_empty() || relay::is_transparent_hop(&leg.proxy)
                });
            path.groups.push(Arc::clone(&node.proxy));
            if path.legs.is_empty() {
                return None;
            }
            consider(search, path)
        };
        let empty = Path::empty(self.transport_scope, metadata.is_internal());
        if exit {
            self.relay_exit(&node.members, metadata, depth, empty, &mut complete)
        } else {
            self.relay_transit(&node.members, metadata, depth, empty, &mut complete)
        }
    }

    fn relay_exit(
        &mut self,
        members: &[usize],
        metadata: &Metadata,
        depth: usize,
        mut tail: Path,
        consider: &mut ConsiderPath<'_, 'a>,
    ) -> Option<Pick> {
        let split = members
            .iter()
            .rposition(|&i| !relay::is_transparent_hop(&self.graph.nodes[i].proxy))
            .map_or(1, |pos| pos + 1)
            .min(members.len());
        let (through_exit, transparent_tail) = members.split_at(split);
        let (&last, prefix) = through_exit.split_last()?;
        if !transparent_tail.is_empty() {
            let empty = Path::empty(self.transport_scope, metadata.is_internal());
            let mut suffix = self
                .relay_transit(transparent_tail, metadata, depth, empty, &mut |_, path| {
                    Some(Pick { path, delay: None })
                })?
                .path;
            suffix.append(tail);
            tail = suffix;
        }
        self.visit(last, metadata, true, depth, &mut |search, mut path| {
            let carries_exit = path.has_proxy_hop();
            path.append(search.copy_relay_path(&tail)?);
            if prefix.is_empty() {
                return consider(search, path);
            }
            if !carries_exit {
                return search.relay_exit(prefix, metadata, depth - 1, path, consider);
            }
            let empty = Path::empty(search.transport_scope, metadata.is_internal());
            search.relay_transit(
                prefix,
                metadata,
                depth,
                empty,
                &mut |search, mut leading| {
                    leading.append(search.copy_relay_path(&path)?);
                    consider(search, leading)
                },
            )
        })
    }

    fn relay_transit(
        &mut self,
        members: &[usize],
        metadata: &Metadata,
        depth: usize,
        mut prefix: Path,
        consider: &mut ConsiderPath<'_, 'a>,
    ) -> Option<Pick> {
        for (pos, &member) in members.iter().enumerate() {
            if self.graph.nodes[member].transit_alternatives && depth > 0 {
                let mut visited = false;
                let picked = self.visit(member, metadata, false, depth, &mut |search, choice| {
                    visited = true;
                    let mut leading = search.copy_relay_path(&prefix)?;
                    leading.append(choice);
                    search.relay_transit(
                        &members[pos + 1..],
                        metadata,
                        depth - 1,
                        leading,
                        consider,
                    )
                });
                if visited {
                    return picked;
                }
                prefix.usable = false;
                break;
            }
            let Some(path) = self.transit(member, metadata, depth) else {
                prefix.usable = false;
                break;
            };
            prefix.append(path);
        }
        consider(self, prefix)
    }

    fn transit(&mut self, index: usize, metadata: &Metadata, depth: usize) -> Option<Path> {
        self.visit(index, metadata, false, depth, &mut |_, path| {
            path.usable.then_some(Pick { path, delay: None })
        })
        .map(|pick| pick.path)
    }

    fn leaf(&mut self, index: usize, metadata: &Metadata, depth: usize) -> Path {
        let node = &self.graph.nodes[index];
        let mut path = Path::leaf(
            Arc::clone(&node.proxy),
            self.transport_scope,
            metadata.is_internal(),
        );
        if !node.proxy.app_route_available()
            || matches!(
                node.proxy.adapter_type(),
                AdapterType::Reject
                    | AdapterType::RejectDrop
                    | AdapterType::Pass
                    | AdapterType::PassRule
            )
        {
            path.usable = false;
            return path;
        }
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
            if let Some(front) = self.transit(*front, &front_meta, depth) {
                path.legs[0].front = Some((name.clone(), Arc::new(BoundFront(front))));
            } else {
                path.usable = false;
            }
        }
        path
    }

    pub(super) fn probes(&mut self, metadata: &Metadata) -> Vec<Path> {
        let mut found = Vec::new();
        self.visit(0, metadata, true, MAX_DEPTH, &mut |search, path| {
            if path.usable
                && path.exit().adapter_type() != AdapterType::Direct
                && search.candidate.matches(path.exit().as_ref())
            {
                found.push(path);
            }
            None
        });
        found
    }
}
