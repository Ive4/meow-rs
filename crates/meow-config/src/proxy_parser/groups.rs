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
        meow_proxy::SwitchStrategy::Balanced,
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
        meow_proxy::SwitchStrategy::Balanced,
    )
}

/// Variant of [`parse_proxy_group_with_store`] that carries both strictness
/// and the top-level inherited `switch-strategy`.
pub fn parse_proxy_group_with_options(
    config: &crate::raw::RawProxyGroup,
    existing_proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxies: &[Arc<dyn Proxy>],
    providers: &HashMap<String, Arc<crate::proxy_provider::ProxyProvider>>,
    store: Option<&meow_proxy::SelectorWriter>,
    strict: bool,
    default_strategy: meow_proxy::SwitchStrategy,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_group_inner(
        config,
        existing_proxies,
        include_all_proxies,
        strict,
        providers,
        store,
        default_strategy,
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
        meow_proxy::SwitchStrategy::Balanced,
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
        meow_proxy::SwitchStrategy::Balanced,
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
    default_strategy: meow_proxy::SwitchStrategy,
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
    let mut seen_static: std::collections::HashSet<SmolStr> = std::collections::HashSet::new();
    let mut wildcard_patterns: Vec<String> = Vec::new();
    let wildcard_exclude_filter = config
        .exclude_filter
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(fancy_regex::Regex::new)
        .transpose()
        .map_err(|err| format!("group '{}': exclude-filter regex error: {err}", config.name))?;
    let wildcard_exclude_types: Vec<String> = config
        .exclude_type
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .flat_map(|s| s.split('|'))
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let has_providers = config.include_all.unwrap_or(false)
        || config.include_all_providers.unwrap_or(false)
        || config.use_providers.as_ref().is_some_and(|u| !u.is_empty());

    let proxy_names = config.proxies.as_deref().unwrap_or(&[]);
    for name in proxy_names {
        match existing_proxies.get(name.as_str()) {
            Some(proxy) if static_filter.keep_explicit(name) => {
                seen_static.insert(SmolStr::from(proxy.name()));
                proxies.push(Arc::clone(proxy));
            }
            Some(_) => {}
            None if name.contains('*') || name.contains('?') => {
                // Wildcard pattern (literal-first miss): expand against static
                // leaf proxies (excluding built-ins, groups, and self),
                // preserving pattern order and deduplicating.
                wildcard_patterns.push(name.clone());
                let mut matched_any = false;
                for leaf in include_all_proxies {
                    let leaf_name = leaf.name();
                    if leaf_name == config.name {
                        continue;
                    }
                    if !crate::proxy_provider::wildcard_matches(name, leaf_name) {
                        continue;
                    }
                    if wildcard_exclude_filter
                        .as_ref()
                        .is_some_and(|re| re.is_match(leaf_name).unwrap_or(false))
                    {
                        continue;
                    }
                    if wildcard_exclude_types.iter().any(|t| {
                        t.eq_ignore_ascii_case(&leaf.adapter_type().to_string())
                            || (leaf.adapter_type() == meow_common::AdapterType::Shadowsocks
                                && t.eq_ignore_ascii_case("ss"))
                            || (leaf.adapter_type() == meow_common::AdapterType::ShadowsocksR
                                && t.eq_ignore_ascii_case("ssr"))
                    }) {
                        continue;
                    }
                    matched_any = true;
                    if seen_static.insert(SmolStr::from(leaf_name)) {
                        proxies.push(Arc::clone(leaf));
                    }
                }
                if !matched_any && !has_providers {
                    tracing::warn!(
                        "Wildcard '{}' matched 0 proxies for group '{}'",
                        name,
                        config.name
                    );
                }
            }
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

    // Group-level filter/exclude-filter/exclude-type (issue #358) plus any
    // wildcard entries from `proxies:` so provider refreshes dynamically match
    // them too.
    let group_filter = crate::proxy_provider::GroupFilter::from_raw_group_with_wildcards(
        config,
        wildcard_patterns,
    )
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
            validate_group_chain_url(config)?;
            let strategy = resolve_group_switch_strategy(config, default_strategy)?;
            let default_tolerance = match strategy {
                meow_proxy::SwitchStrategy::Balanced => 120,
                meow_proxy::SwitchStrategy::Conservative => 200,
                meow_proxy::SwitchStrategy::Sensitive => 50,
                meow_proxy::SwitchStrategy::Classic => 150,
            };
            let tolerance = config.tolerance.unwrap_or(default_tolerance);
            let mut resilience = meow_proxy::DialResilienceOptions::for_strategy(strategy, false);
            apply_dial_resilience_overrides(&mut resilience, config, strategy, false);
            let group = UrlTestGroup::new_with_providers(&config.name, proxies, tolerance, slots)
                .with_runtime_options(
                    config
                        .url
                        .clone()
                        .unwrap_or_else(|| meow_common::DEFAULT_HEALTH_CHECK_URL.to_string()),
                    config.expected_status.clone().unwrap_or_default(),
                    selector_store.cloned(),
                )
                .with_app_route_source_options(app_route_source_options)
                .with_display(group_display(config))
                .with_resilience(resilience)
                .with_quality_policy(meow_proxy::QualityPolicy::for_strategy(strategy));
            Ok(Arc::new(group))
        }
        "fallback" => {
            validate_group_chain_url(config)?;
            let strategy = resolve_group_switch_strategy(config, default_strategy)?;
            let mut resilience = meow_proxy::DialResilienceOptions::for_strategy(strategy, false);
            apply_dial_resilience_overrides(&mut resilience, config, strategy, false);
            let group = FallbackGroup::new_with_providers(&config.name, proxies, slots)
                .with_runtime_options(
                    config
                        .url
                        .clone()
                        .unwrap_or_else(|| meow_common::DEFAULT_HEALTH_CHECK_URL.to_string()),
                    config.expected_status.clone().unwrap_or_default(),
                    selector_store.cloned(),
                )
                .with_app_route_source_options(app_route_source_options)
                .with_display(group_display(config))
                .with_resilience(resilience)
                .with_quality_policy(meow_proxy::QualityPolicy::for_strategy(strategy));
            Ok(Arc::new(group))
        }
        "auto" => {
            let strategy = resolve_group_switch_strategy(config, default_strategy)?;
            let mut options = meow_proxy::AutoGroupOptions::for_strategy(strategy);
            if let Some(tolerance) = config.tolerance {
                options.tolerance_ms = tolerance;
            }
            if let Some(relative_margin) = parse_relative_margin(config)? {
                options.relative_margin = relative_margin;
            }
            if let Some(min_stay) = config.min_stay {
                options.min_stay = std::time::Duration::from_secs(min_stay);
            }
            if let Some(promotion_streak) = config.promotion_streak {
                options.promotion_streak = promotion_streak.max(1);
            }
            if let Some(slow_throughput_kbps) = config.slow_throughput_kbps {
                options.slow_throughput_kbps = slow_throughput_kbps;
            }
            apply_dial_resilience_overrides(&mut options.resilience, config, strategy, true);
            let group =
                meow_proxy::AutoGroup::new_with_providers(&config.name, proxies, slots, options)
                    .with_runtime_options(
                        config
                            .url
                            .clone()
                            .unwrap_or_else(|| meow_common::DEFAULT_HEALTH_CHECK_URL.to_string()),
                        config.expected_status.clone().unwrap_or_default(),
                        selector_store.cloned(),
                    )
                    .with_app_route_source_options(app_route_source_options)
                    .with_display(group_display(config));
            Ok(Arc::new(group))
        }
        "load-balance" => {
            validate_group_chain_url(config)?;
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
                    .unwrap_or_else(|| meow_common::DEFAULT_HEALTH_CHECK_URL.to_string()),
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

fn validate_group_chain_url(config: &crate::raw::RawProxyGroup) -> std::result::Result<(), String> {
    if let Some(chain_url) = config.chain_url.as_deref() {
        if !meow_proxy::health::is_valid_probe_url(chain_url) {
            return Err(format!(
                "group '{}': invalid chain-url '{chain_url}' (expected http:// or https:// URL)",
                config.name
            ));
        }
    }
    Ok(())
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
        ("chain-url", config.chain_url.is_some()),
        ("interval", config.interval.is_some()),
        ("lazy", config.lazy.is_some()),
        ("tolerance", config.tolerance.is_some()),
        ("expected-status", config.expected_status.is_some()),
    ] {
        if present {
            let note = match field {
                "tolerance" => " (upstream: `tolerance` is a `url-test`-only field)",
                "chain-url" => " (only automatic groups acting as a dialer-proxy probe chains)",
                _ => {
                    " (upstream: sweeps static members of all group types since \
                     mihomo 90bf158; meow does not — Class B ADR-0002)"
                }
            };
            tracing::warn!(
                group = name,
                "{group_type}: '{field}' is not used by {group_type} groups and will be \
                 ignored.{note}"
            );
        }
    }
    for (field, present) in [
        ("switch-strategy", config.switch_strategy.is_some()),
        ("relative-margin", config.relative_margin.is_some()),
    ] {
        if present {
            tracing::warn!(
                group = name,
                "{group_type}: '{field}' only applies to automatic groups and will be ignored."
            );
        }
    }
}

fn resolve_group_switch_strategy(
    config: &crate::raw::RawProxyGroup,
    default_strategy: meow_proxy::SwitchStrategy,
) -> std::result::Result<meow_proxy::SwitchStrategy, String> {
    match config.switch_strategy.as_deref() {
        None => Ok(default_strategy),
        Some(value) => meow_proxy::SwitchStrategy::parse(value).ok_or_else(|| {
            format!(
                "group '{}': invalid switch-strategy '{}': expected balanced, conservative, sensitive, or classic",
                config.name, value
            )
        }),
    }
}

fn parse_relative_margin(
    config: &crate::raw::RawProxyGroup,
) -> std::result::Result<Option<f64>, String> {
    let Some(val) = config.relative_margin else {
        return Ok(None);
    };
    if !val.is_finite() || !(0.0..=2.0).contains(&val) {
        return Err(format!(
            "group '{}': relative-margin must be a finite value between 0.0 and 2.0",
            config.name
        ));
    }
    Ok(Some(val))
}

fn apply_dial_resilience_overrides(
    resilience: &mut meow_proxy::DialResilienceOptions,
    config: &crate::raw::RawProxyGroup,
    strategy: meow_proxy::SwitchStrategy,
    is_auto: bool,
) {
    let has_overrides = config.dial_failover.is_some()
        || config.hedge_dial.is_some()
        || config.hedge_delay_ms.is_some();
    if !has_overrides {
        return;
    }
    if let Some(v) = config.dial_failover {
        resilience.dial_failover = v;
    }
    if let Some(v) = config.hedge_dial {
        resilience.hedge_dial = v;
    }
    if let Some(ms) = config.hedge_delay_ms {
        resilience.hedge_delay_ms = Some(ms);
    }
    resilience.circuit_breaker = (is_auto && strategy != meow_proxy::SwitchStrategy::Classic)
        || resilience.dial_failover
        || resilience.hedge_dial;
    let active_attempts = if is_auto && matches!(strategy, meow_proxy::SwitchStrategy::Sensitive) {
        3
    } else {
        2
    };
    resilience.max_attempts = if resilience.dial_failover || resilience.hedge_dial {
        resilience.max_attempts.max(active_attempts)
    } else {
        1
    };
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

#[cfg(test)]
mod wildcard_and_auto_tests {
    use super::*;
    use meow_proxy::direct::DirectAdapter;

    struct TestLeaf {
        name: String,
        health: meow_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for TestLeaf {
        fn name(&self) -> &str {
            &self.name
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Http
        }
        fn addr(&self) -> &str {
            "127.0.0.1:8080"
        }
        fn support_udp(&self) -> bool {
            false
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
        async fn dial_tcp(
            &self,
            _: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            Err(meow_common::MeowError::Proxy("test".into()))
        }
        async fn dial_udp(
            &self,
            _: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::UdpNotSupported)
        }
    }

    impl Proxy for TestLeaf {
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
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            self.health.delay_history()
        }
    }

    fn leaf(name: &str) -> Arc<dyn Proxy> {
        Arc::new(TestLeaf {
            name: name.to_string(),
            health: meow_common::ProxyHealth::new(),
        })
    }

    fn base_group(name: &str, group_type: &str, proxies: Vec<&str>) -> crate::raw::RawProxyGroup {
        crate::raw::RawProxyGroup {
            name: name.to_string(),
            group_type: group_type.to_string(),
            proxies: Some(proxies.into_iter().map(String::from).collect()),
            url: None,
            chain_url: None,
            interval: None,
            timeout: None,
            tolerance: None,
            expected_status: None,
            strategy: None,
            lazy: None,
            use_providers: None,
            filter: None,
            exclude_filter: None,
            exclude_type: None,
            include_all: None,
            include_all_proxies: None,
            include_all_providers: None,
            source_name_prefix: None,
            disable_udp: None,
            node_name_contains: None,
            app_route_source_ids: None,
            empty_fallback: None,
            hidden: None,
            icon: None,
            health_policy: None,
            min_stay: None,
            promotion_streak: None,
            dial_failover: None,
            hedge_dial: None,
            hedge_delay_ms: None,
            slow_throughput_kbps: None,
            switch_strategy: None,
            relative_margin: None,
            extra: Default::default(),
        }
    }

    #[test]
    fn wildcard_preserves_tier_order_deduplicates_and_excludes_builtins() {
        let direct: Arc<dyn Proxy> = Arc::new(WrappedProxy::new(Box::new(DirectAdapter::new())));
        let leaves = vec![
            leaf("HK-01"),
            leaf("HK-IEPL-01"),
            leaf("HK-IEPL-02"),
            leaf("SG-1"),
            leaf("SG-10"),
        ];
        let mut existing: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        existing.insert(SmolStr::new("DIRECT"), Arc::clone(&direct));
        for p in &leaves {
            existing.insert(SmolStr::from(p.name()), Arc::clone(p));
        }

        let cfg = base_group(
            "Auto-Tiered",
            "auto",
            vec!["HK-IEPL-*", "HK-*", "SG-?", "DIRECT"],
        );
        assert!(cfg.checks_members());
        let group =
            parse_proxy_group(&cfg, &existing, &leaves, &HashMap::new()).expect("group builds");
        assert_eq!(group.adapter_type(), meow_common::AdapterType::Auto);
        assert_eq!(
            group.members().unwrap(),
            vec!["HK-IEPL-01", "HK-IEPL-02", "HK-01", "SG-1", "DIRECT"]
        );
    }

    #[test]
    fn wildcard_prefers_exact_literal_match_over_glob_expansion() {
        let leaves = vec![leaf("HK *2.0x"), leaf("HK 1.0x"), leaf("HK-01")];
        let mut existing: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        for p in &leaves {
            existing.insert(SmolStr::from(p.name()), Arc::clone(p));
        }

        let cfg = base_group("Literal", "fallback", vec!["HK *2.0x"]);
        let group =
            parse_proxy_group(&cfg, &existing, &leaves, &HashMap::new()).expect("group builds");
        assert_eq!(group.members().unwrap(), vec!["HK *2.0x"]);
    }

    #[test]
    fn wildcard_respects_exclude_filter() {
        let leaves = vec![leaf("HK-01"), leaf("HK-Expired"), leaf("HK-02")];
        let mut existing: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        for p in &leaves {
            existing.insert(SmolStr::from(p.name()), Arc::clone(p));
        }

        let mut cfg = base_group("Filtered", "auto", vec!["HK-*"]);
        cfg.exclude_filter = Some("Expired".to_string());
        let group =
            parse_proxy_group(&cfg, &existing, &leaves, &HashMap::new()).expect("group builds");
        assert_eq!(group.members().unwrap(), vec!["HK-01", "HK-02"]);
    }

    #[test]
    fn switch_strategy_presets_apply_defaults_and_allow_overrides() {
        let leaves = vec![leaf("HK-01"), leaf("HK-02")];
        let mut existing: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        for p in &leaves {
            existing.insert(SmolStr::from(p.name()), Arc::clone(p));
        }

        // Default is Balanced: hedge_dial is disabled and thresholds are relaxed.
        let cfg_auto = base_group("Auto-Default", "auto", vec!["HK-*"]);
        let group =
            parse_proxy_group(&cfg_auto, &existing, &leaves, &HashMap::new()).expect("auto builds");
        let auto = group
            .as_any()
            .expect("AutoGroup Any")
            .downcast_ref::<meow_proxy::AutoGroup>()
            .expect("AutoGroup");
        assert!(!auto.options().resilience.hedge_dial);
        assert!(auto.options().resilience.dial_failover);
        assert_eq!(auto.options().tolerance_ms, 120);
        assert_eq!(auto.options().min_stay, std::time::Duration::from_secs(180));
        assert_eq!(auto.options().promotion_streak, 3);
        assert_eq!(auto.options().quality_policy.timeout_threshold, 3);
        assert_eq!(auto.options().quality_policy.refused_threshold, 2);

        // Top-level Conservative inherited unless per-group switch-strategy overrides it.
        let group_cons = parse_proxy_group_with_options(
            &cfg_auto,
            &existing,
            &leaves,
            &HashMap::new(),
            None,
            true,
            meow_proxy::SwitchStrategy::Conservative,
        )
        .expect("conservative auto builds");
        let auto_cons = group_cons
            .as_any()
            .expect("AutoGroup Any")
            .downcast_ref::<meow_proxy::AutoGroup>()
            .expect("AutoGroup");
        assert_eq!(auto_cons.options().tolerance_ms, 200);
        assert_eq!(auto_cons.options().slow_throughput_kbps, 0.0);
        assert!(!auto_cons.options().resilience.hedge_dial);

        // Sensitive preset + explicit override for tolerance.
        let mut cfg_sens = base_group("Auto-Sensitive", "auto", vec!["HK-*"]);
        cfg_sens.switch_strategy = Some("sensitive".to_string());
        cfg_sens.tolerance = Some(80);
        let group_sens = parse_proxy_group_with_options(
            &cfg_sens,
            &existing,
            &leaves,
            &HashMap::new(),
            None,
            true,
            meow_proxy::SwitchStrategy::Conservative,
        )
        .expect("sensitive override builds");
        let auto_sens = group_sens
            .as_any()
            .expect("AutoGroup Any")
            .downcast_ref::<meow_proxy::AutoGroup>()
            .expect("AutoGroup");
        assert!(auto_sens.options().resilience.hedge_dial);
        assert_eq!(auto_sens.options().tolerance_ms, 80);
        assert_eq!(auto_sens.options().promotion_streak, 2);

        // url-test Classic vs Balanced defaults.
        let cfg_ut = base_group("UT", "url-test", vec!["HK-*"]);
        let group_ut_bal =
            parse_proxy_group(&cfg_ut, &existing, &leaves, &HashMap::new()).expect("ut balanced");
        let ut_bal = group_ut_bal
            .as_any()
            .expect("UrlTestGroup Any")
            .downcast_ref::<meow_proxy::UrlTestGroup>()
            .expect("UrlTestGroup");
        assert_eq!(ut_bal.tolerance(), 120);
        assert!(ut_bal.resilience().circuit_breaker);
        assert!(!ut_bal.resilience().hedge_dial);

        let group_ut_cls = parse_proxy_group_with_options(
            &cfg_ut,
            &existing,
            &leaves,
            &HashMap::new(),
            None,
            true,
            meow_proxy::SwitchStrategy::Classic,
        )
        .expect("ut classic");
        let ut_cls = group_ut_cls
            .as_any()
            .expect("UrlTestGroup Any")
            .downcast_ref::<meow_proxy::UrlTestGroup>()
            .expect("UrlTestGroup");
        assert_eq!(ut_cls.tolerance(), 150);
        assert_eq!(
            ut_cls.resilience(),
            meow_proxy::DialResilienceOptions::legacy()
        );

        // Unknown switch-strategy or out-of-range relative-margin must fail.
        let mut cfg_bad = base_group("Bad", "auto", vec!["HK-*"]);
        cfg_bad.switch_strategy = Some("turbo".to_string());
        assert!(parse_proxy_group(&cfg_bad, &existing, &leaves, &HashMap::new()).is_err());

        let mut cfg_bad_margin = base_group("BadMargin", "auto", vec!["HK-*"]);
        cfg_bad_margin.relative_margin = Some(2.5);
        assert!(parse_proxy_group(&cfg_bad_margin, &existing, &leaves, &HashMap::new()).is_err());
    }
}
