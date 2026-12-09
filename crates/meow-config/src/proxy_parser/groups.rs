use super::*;

pub fn parse_proxy_group(
    config: &crate::raw::RawProxyGroup,
    existing_proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxies: &[Arc<dyn Proxy>],
    providers: &HashMap<String, Arc<crate::proxy_provider::ProxyProvider>>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_group_inner(
        config,
        existing_proxies,
        include_all_proxies,
        true,
        providers,
        None,
    )
}

/// Variant of [`parse_proxy_group`] that wires a persistent [`meow_proxy::SelectorStore`]
/// into any `type: select` group it builds, so user picks survive restart.
pub fn parse_proxy_group_with_store(
    config: &crate::raw::RawProxyGroup,
    existing_proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxies: &[Arc<dyn Proxy>],
    providers: &HashMap<String, Arc<crate::proxy_provider::ProxyProvider>>,
    store: Option<&meow_proxy::SelectorWriter>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_group_inner(
        config,
        existing_proxies,
        include_all_proxies,
        true,
        providers,
        store,
    )
}

/// Lenient variant: unknown members are warned and skipped rather than
/// erroring out. The multi-pass group resolver uses the corresponding
/// with-store variant when strict resolution stalls and every declared group
/// dependency has been built, and again on its final fallback when no further
/// progress is possible. This preserves meow-rs's existing missing-member
/// behavior; mihomo instead rejects a group whose static member name is
/// missing.
pub fn parse_proxy_group_lenient(
    config: &crate::raw::RawProxyGroup,
    existing_proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxies: &[Arc<dyn Proxy>],
    providers: &HashMap<String, Arc<crate::proxy_provider::ProxyProvider>>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_group_inner(
        config,
        existing_proxies,
        include_all_proxies,
        false,
        providers,
        None,
    )
}

/// Lenient variant with persistent-selector wiring; see
/// [`parse_proxy_group_lenient`].
pub fn parse_proxy_group_lenient_with_store(
    config: &crate::raw::RawProxyGroup,
    existing_proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxies: &[Arc<dyn Proxy>],
    providers: &HashMap<String, Arc<crate::proxy_provider::ProxyProvider>>,
    store: Option<&meow_proxy::SelectorWriter>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_group_inner(
        config,
        existing_proxies,
        include_all_proxies,
        false,
        providers,
        store,
    )
}

/// Filters the static part of groups that expand the top-level proxy list.
/// The positive filter applies only to expanded names. The exclusion also
/// applies to explicit names, matching mihomo's later aggregate exclusion.
pub(crate) struct StaticGroupFilter {
    pub(crate) expand: bool,
    filter: Option<fancy_regex::Regex>,
    exclude: Option<fancy_regex::Regex>,
}

impl StaticGroupFilter {
    pub(crate) fn from_group(
        config: &crate::raw::RawProxyGroup,
    ) -> std::result::Result<Self, String> {
        // Relay has its own fixed-chain semantics. Only its existing
        // include-all-proxies expansion contributes hops.
        let relay = config.group_type == "relay";
        let expand = config.include_all_proxies.unwrap_or(false)
            || (!relay && config.include_all.unwrap_or(false));
        let compile = |value: Option<&str>, field: &str| {
            value
                .filter(|value| expand && !relay && !value.is_empty())
                .map(fancy_regex::Regex::new)
                .transpose()
                .map_err(|err| format!("group '{}': {field} regex error: {err}", config.name))
        };
        Ok(Self {
            expand,
            filter: compile(config.filter.as_deref(), "filter")?,
            exclude: compile(config.exclude_filter.as_deref(), "exclude-filter")?,
        })
    }

    pub(crate) fn keep_explicit(&self, name: &str) -> bool {
        !self
            .exclude
            .as_ref()
            .is_some_and(|re| re.is_match(name).unwrap_or(false))
    }

    pub(crate) fn keep_expanded(&self, name: &str) -> bool {
        self.expand
            && self
                .filter
                .as_ref()
                .is_none_or(|re| re.is_match(name).unwrap_or(false))
            && self.keep_explicit(name)
    }
}

fn parse_proxy_group_inner(
    config: &crate::raw::RawProxyGroup,
    existing_proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxies: &[Arc<dyn Proxy>],
    strict: bool,
    providers: &HashMap<String, Arc<crate::proxy_provider::ProxyProvider>>,
    selector_store: Option<&meow_proxy::SelectorWriter>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    if config.group_type == "app-route" {
        return parse_app_route(config, existing_proxies, strict);
    }
    let static_filter = StaticGroupFilter::from_group(config)?;
    let mut expanded = Vec::new();
    if static_filter.expand {
        expanded.extend(
            include_all_proxies
                .iter()
                .filter(|proxy| static_filter.keep_expanded(proxy.name()))
                .map(Arc::clone),
        );
    }
    let mut proxies: Vec<Arc<dyn Proxy>> = Vec::new();

    let proxy_names = config.proxies.as_deref().unwrap_or(&[]);
    for name in proxy_names {
        match existing_proxies.get(name.as_str()) {
            Some(proxy) if static_filter.keep_explicit(name) => proxies.push(Arc::clone(proxy)),
            Some(_) => {}
            None if strict => {
                return Err(format!(
                    "group '{}' references unknown proxy '{}'",
                    config.name, name
                ));
            }
            None => {
                tracing::warn!(
                    "Proxy '{}' not found for group '{}', skipping",
                    name,
                    config.name
                );
            }
        }
    }
    // Mihomo places explicit names before the sorted expansion and preserves
    // repeats. Relay keeps the existing expansion-first chain order.
    if config.group_type == "relay" {
        expanded.append(&mut proxies);
        proxies = expanded;
    } else {
        proxies.append(&mut expanded);
    }

    // Group-level filter/exclude-filter/exclude-type (issue #358): applies to
    // provider-sourced members only, mirroring mihomo (static `proxies:`
    // members bypass it — upstream never filters compatible providers).
    let group_filter = crate::proxy_provider::GroupFilter::from_raw_group(config)
        .map_err(|e| format!("group '{}': {e}", config.name))?;
    let provider_slot = |p: &Arc<crate::proxy_provider::ProxyProvider>| match &group_filter {
        Some(f) => p.derived_slot(f),
        None => Arc::clone(&p.slot),
    };

    // Collect provider slots: include_all wires every non-scoped provider;
    // use: wires specific ones. include-all iterates the map sorted by provider
    // name so the slot order — which defines a load-balance pick space and a
    // selector's default member — is stable across restarts/rebuilds
    // instead of following HashMap iteration order.
    let include_all_providers =
        config.include_all.unwrap_or(false) || config.include_all_providers.unwrap_or(false);
    let provider_slots = if include_all_providers {
        let mut sorted: Vec<_> = providers.iter().filter(|(_, p)| !p.is_scoped()).collect();
        sorted.sort_by_key(|(name, _)| name.as_str());
        sorted
            .into_iter()
            .map(|(_, p)| {
                (
                    p.name.as_str(),
                    provider_slot(p),
                    p.subscribe_members_changed(),
                )
            })
            .collect::<Vec<_>>()
    } else {
        // Dedupe `use:` entries: listing the same provider twice would
        // double-count its members in a load-balance pick space (and show
        // them twice in `members()` for every group type). Static `proxies:`
        // duplicates keep their double weight — matching upstream.
        let mut seen = std::collections::HashSet::new();
        let mut slots = Vec::new();
        for pname in config.use_providers.as_deref().unwrap_or(&[]) {
            if !seen.insert(pname.as_str()) {
                continue;
            }
            match providers.get(pname.as_str()) {
                Some(p) => slots.push((
                    p.name.as_str(),
                    provider_slot(p),
                    p.subscribe_members_changed(),
                )),
                // Relay drops provider slots below anyway — an unknown
                // `use:` name there is inert, not a defect (issue #533).
                None if strict && config.group_type != "relay" => {
                    return Err(format!(
                        "group '{}' references unknown provider '{}'",
                        config.name, pname
                    ));
                }
                None => {
                    tracing::warn!(
                        "proxy-provider '{}' not found for group '{}', skipping",
                        pname,
                        config.name
                    );
                }
            }
        }
        slots
    };

    if proxies.is_empty() && provider_slots.is_empty() {
        return Err(format!(
            "group '{}' has no valid proxies or providers",
            config.name
        ));
    }

    if config.health_policy.is_some() && config.group_type != "load-balance" {
        return Err(format!(
            "group '{}': health-policy is only supported on load-balance groups",
            config.name
        ));
    }

    let mut provider_names = Vec::with_capacity(provider_slots.len());
    let mut slots = Vec::with_capacity(provider_slots.len());
    let mut provider_watches = Vec::with_capacity(provider_slots.len());
    for (name, slot, watch) in provider_slots {
        provider_names.push(SmolStr::new(name));
        slots.push(slot);
        provider_watches.push(watch);
    }
    let app_route_source_options = AppRouteSourceOptions {
        name_prefix: config.source_name_prefix.as_deref().map(Into::into),
        disable_udp: config.disable_udp.unwrap_or(false),
        providers: if config.group_type == "relay" {
            Vec::new()
        } else {
            provider_names
        },
        probe_url: config
            .url
            .as_deref()
            .filter(|url| !url.is_empty())
            .map(Into::into),
        expected_status: config
            .expected_status
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(Into::into),
        timeout_ms: config.timeout.filter(|&timeout| timeout != 0),
    };

    match config.group_type.as_str() {
        "select" => {
            // Class B (ADR-0002): `select` never runs a health-check loop —
            // upstream sweeps its static members since mihomo 90bf158, so
            // warn on the inert probe fields instead of ignoring silently.
            warn_inert_health_fields("select", &config.name, config);
            let mut group = SelectorGroup::new_with_providers(&config.name, proxies, slots)
                .with_app_route_source_options(app_route_source_options)
                .with_display(group_display(config));
            if let Some(store) = selector_store {
                group = group.with_store(store.clone());
            }
            Ok(Arc::new(group))
        }
        "url-test" => {
            let tolerance = config.tolerance.unwrap_or(150);
            let group = UrlTestGroup::new_with_providers(&config.name, proxies, tolerance, slots)
                .with_runtime_options(
                    config
                        .url
                        .clone()
                        .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string()),
                    config.expected_status.clone().unwrap_or_default(),
                    selector_store.cloned(),
                )
                .with_app_route_source_options(app_route_source_options)
                .with_display(group_display(config));
            Ok(Arc::new(group))
        }
        "fallback" => {
            let group = FallbackGroup::new_with_providers(&config.name, proxies, slots)
                .with_runtime_options(
                    config
                        .url
                        .clone()
                        .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string()),
                    config.expected_status.clone().unwrap_or_default(),
                    selector_store.cloned(),
                )
                .with_app_route_source_options(app_route_source_options)
                .with_display(group_display(config));
            Ok(Arc::new(group))
        }
        "load-balance" => {
            let strategy = parse_lb_strategy(config.strategy.as_deref())?;
            let mut group = LoadBalanceGroup::new_with_providers(
                &config.name,
                proxies.clone(),
                strategy,
                slots,
            )
            .with_test_url(
                config
                    .url
                    .clone()
                    .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string()),
            )
            .with_provider_watches(provider_watches)
            .with_app_route_source_options(app_route_source_options)
            .with_display(group_display(config));
            if let Some(raw_policy) = &config.health_policy {
                if let Some(nested) = proxies.iter().find(|p| p.members().is_some()) {
                    return Err(format!(
                        "group '{}': load-balance with health-policy does not allow nested group '{}'",
                        config.name,
                        nested.name()
                    ));
                }
                let failure_threshold = raw_policy.failure_threshold.unwrap_or(2);
                if failure_threshold == 0 {
                    return Err(format!(
                        "group '{}': health-policy.failure-threshold must be >= 1",
                        config.name
                    ));
                }
                let recovery_threshold = raw_policy.recovery_threshold.unwrap_or(2);
                if recovery_threshold == 0 {
                    return Err(format!(
                        "group '{}': health-policy.recovery-threshold must be >= 1",
                        config.name
                    ));
                }
                let confirm_delay_ms = raw_policy.confirm_delay_ms.unwrap_or(1000);
                if confirm_delay_ms > 30_000 {
                    return Err(format!(
                        "group '{}': health-policy.confirm-delay-ms exceeds 30000 ms",
                        config.name
                    ));
                }
                let policy = meow_proxy::LbHealthPolicy {
                    require_initial_probe: raw_policy.require_initial_probe.unwrap_or(true),
                    failure_threshold,
                    recovery_threshold,
                    confirm_delay: std::time::Duration::from_millis(confirm_delay_ms),
                    evict_on_refused: raw_policy.evict_on_refused.unwrap_or(true),
                    dial_failover: raw_policy.dial_failover.unwrap_or(true),
                };
                let interval_secs = config.interval.unwrap_or(30);
                let timeout_ms = config
                    .timeout
                    .filter(|&t| t > 0)
                    .unwrap_or(meow_common::health_check::DEFAULT_DELAY_TEST_TIMEOUT_MS)
                    .min(meow_common::health_check::MAX_DELAY_TEST_TIMEOUT_MS);
                let lazy = config.lazy.unwrap_or(true);
                let expected_status = config
                    .expected_status
                    .clone()
                    .unwrap_or_else(|| "204".to_string());
                group = group
                    .with_expected_status(expected_status)
                    .with_probe_timing(interval_secs, timeout_ms, lazy)
                    .with_health_policy(policy);
            } else {
                let interval_secs = config.interval.unwrap_or(300);
                let timeout_ms = config
                    .timeout
                    .filter(|&t| t > 0)
                    .unwrap_or(meow_common::health_check::DEFAULT_DELAY_TEST_TIMEOUT_MS)
                    .min(meow_common::health_check::MAX_DELAY_TEST_TIMEOUT_MS);
                let lazy = config.lazy.unwrap_or(false);
                group = group
                    .with_expected_status(config.expected_status.clone().unwrap_or_default())
                    .with_probe_timing(interval_secs, timeout_ms, lazy);
            }
            Ok(Arc::new(group))
        }
        "relay" => {
            // Relay is a fixed static chain — `use:`/`include-all` provider
            // members are dropped here (upstream accepts provider members;
            // `RelayGroup` here is static-only). `parse_relay_group` warns
            // per dropped config field.
            parse_relay_group(&config.name, proxies, config, app_route_source_options)
        }
        _ => Err(format!("unsupported group type: {}", config.group_type)),
    }
}

fn parse_app_route(
    config: &crate::raw::RawProxyGroup,
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    strict: bool,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    let names = config.proxies.as_deref().unwrap_or_default();
    if config
        .empty_fallback
        .as_deref()
        .is_some_and(|name| name != "REJECT")
    {
        return Err(format!(
            "group '{}': app-route empty-fallback must be REJECT",
            config.name
        ));
    }
    if config.include_all.unwrap_or(false)
        || config.include_all_proxies.unwrap_or(false)
        || config.include_all_providers.unwrap_or(false)
        || config
            .use_providers
            .as_ref()
            .is_some_and(|providers| !providers.is_empty())
    {
        return Err(format!(
            "group '{}': app-route sources must be listed in proxies",
            config.name
        ));
    }
    let keywords = config.node_name_contains.as_ref();
    let source_ids = config.app_route_source_ids.as_ref();
    if let Some(name) = source_ids
        .into_iter()
        .flat_map(|ids| ids.keys())
        .filter(|name| !names.contains(name))
        .min()
    {
        return Err(format!(
            "group '{}': app-route-source-ids references unknown candidate '{name}'",
            config.name
        ));
    }
    if let Some(name) = keywords
        .into_iter()
        .flat_map(|keywords| keywords.keys())
        .filter(|name| !names.contains(name))
        .min()
    {
        return Err(format!(
            "group '{}': node-name-contains references unknown candidate '{name}'",
            config.name
        ));
    }
    let reject = proxies
        .get("REJECT")
        .filter(|proxy| proxy.adapter_type() == AdapterType::Reject)
        .ok_or_else(|| format!("group '{}': app-route needs REJECT", config.name))?;
    let mut candidates = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for name in names {
        if !seen.insert(name) {
            return Err(format!(
                "group '{}': duplicate app-route candidate '{name}'",
                config.name
            ));
        }
        if let Some(proxy) = proxies.get(name.as_str()) {
            if proxy.adapter_type() != AdapterType::Reject {
                let keyword = keywords
                    .and_then(|map| map.get(name))
                    .map_or("", String::as_str);
                candidates.push(
                    AppRouteCandidate::new(Arc::clone(proxy), keyword).with_source_id(
                        source_ids
                            .and_then(|ids| ids.get(name))
                            .map(crate::raw::RawAppRouteSourceId::profile_id),
                    ),
                );
            }
        } else if strict {
            return Err(format!(
                "group '{}' references unknown proxy '{name}'",
                config.name
            ));
        } else {
            tracing::warn!(
                "Proxy '{name}' not found for app-route '{}', skipping",
                config.name
            );
        }
    }
    Ok(Arc::new(
        AppRouteGroup::new(
            &config.name,
            candidates,
            Arc::clone(reject),
            config
                .url
                .clone()
                .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string()),
            config.expected_status.clone().unwrap_or_default(),
            group_display(config),
        )
        .with_probe_timeout(config.timeout.filter(|&timeout| timeout != 0)),
    ))
}

/// Warn-once for each health-check field present on a group type that
/// never runs probes (`select`, `relay`).
///
/// Since mihomo `90bf158` (v1.18.4) upstream health-checks the static
/// members of *every* group type; meow sweeps only `fallback`,
/// `url-test`, and `load-balance` — so `url`/`interval`/`lazy`/
/// `tolerance`/`expected-status` are inert here.  Warn rather than
/// silently ignore (Class B, ADR-0002); full parity is tracked in #555.
/// (`tolerance` is `url-test`-only even upstream, so its "sweeps all
/// group types" note refers to the probe loop, not that field.)
fn warn_inert_health_fields(group_type: &str, name: &str, config: &crate::raw::RawProxyGroup) {
    for (field, present) in [
        ("url", config.url.is_some()),
        ("interval", config.interval.is_some()),
        ("lazy", config.lazy.is_some()),
        ("tolerance", config.tolerance.is_some()),
        ("expected-status", config.expected_status.is_some()),
    ] {
        if present {
            // `tolerance` is `url-test`-only even upstream — the sweep
            // note would wrongly imply upstream honors it here.
            let note = if field == "tolerance" {
                " (upstream: `tolerance` is a `url-test`-only field)"
            } else {
                " (upstream: sweeps static members of all group types since \
                 mihomo 90bf158; meow does not — Class B ADR-0002)"
            };
            tracing::warn!(
                group = name,
                "{group_type}: '{field}' is not used by {group_type} groups and will be \
                 ignored.{note}"
            );
        }
    }
}

/// `(field, present)` pairs for the provider-member fields a
/// `RawProxyGroup` can carry — shared by `warn_dropped_provider_fields`
/// and `parse_relay_group`'s empty-`proxies` diagnostic so the list
/// cannot drift between the warn and the error path.
fn provider_member_fields(config: &crate::raw::RawProxyGroup) -> [(&'static str, bool); 6] {
    [
        (
            "use",
            config
                .use_providers
                .as_deref()
                .is_some_and(|u| !u.is_empty()),
        ),
        ("include-all", config.include_all.unwrap_or(false)),
        (
            "include-all-providers",
            config.include_all_providers.unwrap_or(false),
        ),
        ("filter", config.filter.is_some()),
        ("exclude-filter", config.exclude_filter.is_some()),
        ("exclude-type", config.exclude_type.is_some()),
    ]
}

/// Warn-once for each provider-member field present on a group type that
/// never consumes provider slots (currently only `relay` — upstream
/// `NewRelay` takes providers; `RelayGroup` here is static-only).
/// `filter`/`exclude-*` act on provider members only on every group type,
/// so they are inert wherever no provider can supply members.
fn warn_dropped_provider_fields(group_type: &str, name: &str, config: &crate::raw::RawProxyGroup) {
    for (field, present) in provider_member_fields(config) {
        if present {
            tracing::warn!(
                group = name,
                "{group_type}: '{field}' is not used by {group_type} groups and will be \
                 ignored; {group_type} members come from 'proxies'/'include-all-proxies' \
                 only. (upstream: {group_type} accepts provider members — Class B ADR-0002)"
            );
        }
    }
}

/// Parse a `type: relay` group config block into a `RelayGroup`.
///
/// # Hard errors (Class A per ADR-0002)
///
/// - `proxies` is empty — upstream panics; we hard-error.
/// - `proxies` has length 1 — upstream silently acts as passthrough; we
///   hard-error with a diagnostic pointing to the correct group type.
///
/// # Warn-once (Class B per ADR-0002)
///
/// - `url`/`interval`/`lazy`/`tolerance`/`expected-status` present —
///   ignored; relay has no health-check loop.
/// - `use`/`include-all`/`include-all-providers`/`filter`/`exclude-filter`/
///   `exclude-type` present — ignored; upstream relay accepts provider
///   members, ours is static-only.
///
/// upstream: adapter/outbound/relay.go
fn parse_relay_group(
    name: &str,
    proxies: Vec<Arc<dyn Proxy>>,
    config: &crate::raw::RawProxyGroup,
    source_options: AppRouteSourceOptions,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    // Hard-error: empty proxies list. upstream panics. NOT panic. Class A.
    // A `use:`/`include-all`-only relay reaches here on provider slots
    // alone — name the dropped fields so the user sees why the list is
    // empty instead of a bare "no proxies" error.
    if proxies.is_empty() {
        let provider_hint = if provider_member_fields(config)
            .iter()
            .any(|(_, present)| *present)
        {
            " Provider fields ('use'/'include-all*') do not supply relay \
             members — relay chains come from 'proxies'/'include-all-proxies' \
             only."
        } else {
            ""
        };
        return Err(format!(
            "relay group '{name}': proxies list is empty; \
             relay requires at least 2 proxies.{provider_hint} \
             (upstream: panics; we reject — Class A ADR-0002)"
        ));
    }

    // Hard-error: single proxy. upstream silently acts as passthrough. Class A.
    if proxies.len() < 2 {
        return Err(format!(
            "relay group '{}': requires at least 2 proxies, got {}; \
             use `type: selector` or `type: direct` for a single proxy. \
             (upstream: silently acts as passthrough; we reject — Class A ADR-0002)",
            name,
            proxies.len()
        ));
    }

    // Hard-error: a statically declared `type: rematch` hop can never
    // carry the chain — the leaf's only action is a routing re-entry,
    // not a dial (issue #974: "Rematch is not a meow relay transport
    // hop; reject statically known uses"). A *group* member's dynamic
    // rematch pick is the probe's business: `RelayGroup::unwrap_proxy`
    // surfaces it so the scan transitions, and the cycle guard then
    // closes the loop fail-closed.
    if let Some(hop) = proxies.iter().find(|p| p.rematch_action().is_some()) {
        return Err(format!(
            "relay group '{name}': member '{}' is a rematch control outbound — \
             it cannot be a relay transport hop",
            hop.name()
        ));
    }

    // Warn-once on inert fields (Class B — relay has no probe loop and
    // consumes no provider slots).
    warn_inert_health_fields("relay", name, config);
    warn_dropped_provider_fields("relay", name, config);

    Ok(Arc::new(
        RelayGroup::new(name, proxies)
            .with_app_route_source_options(source_options)
            .with_display(group_display(config)),
    ))
}

/// A group's `hidden:` / `icon:` keys, defaulting to shown with no icon.
fn group_display(config: &crate::raw::RawProxyGroup) -> GroupDisplay {
    GroupDisplay {
        hidden: config.hidden.unwrap_or(false),
        icon: config.icon.as_deref().unwrap_or_default().into(),
    }
}
