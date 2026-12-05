use crate::{
    extras, profile,
    protocol::{self, MethodError},
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Map, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

const DNS_SERVERS: &[&str] = &[
    "nameserver",
    "default-nameserver",
    "fallback",
    "proxy-server-nameserver",
    "direct-nameserver",
];
type Names = HashMap<String, String>;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Base {
    sources: Vec<Source>,
    overlay: String,
    access_rules: Vec<String>,
    application_routes: Vec<ApplicationRoute>,
    test_url: String,
    #[serde(skip)]
    rewrite: bool,
    #[serde(skip)]
    offline_validation: bool,
}

#[derive(Deserialize)]
struct Source {
    #[serde(deserialize_with = "source_id")]
    id: String,
    #[serde(default)]
    path: String,
    yaml: String,
    format: Option<SourceFormat>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum SourceFormat {
    Yaml,
    ProxyList,
}

#[derive(Deserialize)]
struct ApplicationRoute {
    name: String,
    rule: String,
    builtin: Option<RouteBuiltin>,
    sources: Vec<RouteSource>,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum RouteBuiltin {
    Direct,
    Reject,
}

#[derive(Deserialize)]
struct RouteSource {
    #[serde(deserialize_with = "source_id")]
    id: String,
    group: String,
    #[serde(default)]
    keyword: String,
}

#[derive(Default)]
struct SourceNames {
    outbounds: Names,
    groups: Names,
    providers: Names,
    rule_providers: Names,
    sub_rules: Names,
}

fn source_id<'de, D: Deserializer<'de>>(de: D) -> std::result::Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Id {
        Legacy(i64),
        Decimal(String),
    }
    match Id::deserialize(de)? {
        Id::Legacy(id) => Ok(id.to_string()),
        Id::Decimal(id) if !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()) => Ok(id),
        Id::Decimal(_) => Err(serde::de::Error::custom("Expected decimal source ID")),
    }
}

pub(crate) fn build_rewrite(input: &Value, offline_validation: bool) -> protocol::Result<Value> {
    let mut base: Base = serde_json::from_value(input.clone()).map_err(anyhow::Error::from)?;
    if base.sources.is_empty() || base.sources.iter().any(|source| !source.path.is_empty()) {
        return Err(
            MethodError::new("invalid_arguments", "Expected inline profile sources")
                .details(json!({"path":"sources"})),
        );
    }
    base.rewrite = true;
    base.offline_validation = offline_validation;
    let mut compiled = base.merge(&HashMap::new())?;
    profile::patch(&mut compiled.document, &input["overrides"]);
    if offline_validation {
        extras::validate_offline_resources(&compiled.document)?;
    }
    extras::isolate_rewrite_providers(&mut compiled.document)?;
    extras::validate(&compiled.document)?;
    Ok(json!({
        "document":compiled.document,
        "activeSourceIds":compiled.active_source_ids,
        "matchFallbackSource":compiled.fallback_source,
        "issues":compiled.issues,
    }))
}

struct FusionResult<'a> {
    document: Value,
    active_source_ids: Vec<&'a str>,
    fallback_source: Option<&'a str>,
    issues: Vec<Value>,
}

pub(crate) fn decode(base: &Value) -> Result<Option<Base>> {
    if base.get("sources").is_some_and(|value| !value.is_null())
        || base["application-routes"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
    {
        return Ok(Some(serde_json::from_value(base.clone())?));
    }
    Ok(None)
}

impl Base {
    pub(crate) fn has_multiple_sources(&self) -> bool {
        self.sources.len() > 1
    }

    pub(crate) fn build(&self) -> Result<Value> {
        Ok(self.merge(&HashMap::new())?.document)
    }

    pub(crate) fn try_without_invalid_sources(&self) -> Result<Option<Value>> {
        let invalid: HashMap<_, _> = self
            .sources
            .iter()
            .filter_map(|source| {
                let result = source.read().and_then(|document| {
                    crate::extras::validate(&Value::Object(document))
                        .map_err(|err| anyhow::anyhow!("{}", err.message))
                });
                result.err().map(|err| (source.id.as_str(), err))
            })
            .collect();
        if invalid.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.merge(&invalid)?.document))
    }

    fn merge(&self, invalid: &HashMap<&str, anyhow::Error>) -> protocol::Result<FusionResult<'_>> {
        let mut output = Map::new();
        let mut sources = HashMap::new();
        let mut seen = HashSet::new();
        let mut failures = Vec::new();
        let mut active_source_ids = Vec::new();
        let mut issues = Vec::new();
        let mut ordinary = Vec::new();
        let mut fallback = None;
        let mut fallback_source = None;
        let mut invalid_fallback = None;
        for source in &self.sources {
            let id = source.id.as_str();
            if !seen.insert(id) {
                return Err(anyhow::anyhow!("Duplicate fusion source {id}").into());
            }
            let input: protocol::Result<_> = match invalid.get(id) {
                Some(error) => Err(anyhow::anyhow!("{error}").into()),
                None => source
                    .read()
                    .and_then(|mut input| {
                        if self.rewrite {
                            input.retain(|key, value| {
                                !matches!(key.as_str(), "name" | "profile-name")
                                    || !value.is_string()
                            });
                            if let Some(profile) =
                                input.get_mut("profile").and_then(Value::as_object_mut)
                            {
                                profile.retain(|key, value| {
                                    !matches!(key.as_str(), "name" | "title") || !value.is_string()
                                });
                            }
                        }
                        let names = scope_source(
                            &mut input,
                            id,
                            self.rewrite || self.has_multiple_sources(),
                        )?;
                        Ok((input, names))
                    })
                    .map_err(Into::into),
            };
            let input = input.and_then(|(input, names)| {
                let document = Value::Object(input);
                if self.rewrite {
                    if self.offline_validation {
                        extras::validate_offline_resources(&document)?;
                    }
                    extras::validate(&document)?;
                    validate_source_group_refs(&document, &names)?;
                }
                Ok((document, names))
            });
            let (mut input, names) = match input {
                Ok(input) => input,
                Err(error) => {
                    if self.rewrite && error.code == "unsupported_config" {
                        let mut error = error;
                        error.details["profileId"] = json!(id);
                        return Err(error);
                    }
                    let message = format!("Profile {id}: {error}");
                    tracing::warn!("Config fusion skipped {message}");
                    failures.push(message);
                    let field = error.details["path"].as_str().unwrap_or("content");
                    issues.push(json!({"code":"validation_failed","field":field,"profile_id":id,"retryable":false}));
                    continue;
                }
            };
            let input = input.as_object_mut().unwrap();
            active_source_ids.push(id);
            if let Some(Value::Array(rules)) = input.remove("rules") {
                for rule in rules {
                    if let Some(text) = rule.as_str().filter(|text| is_match_rule(text)) {
                        if self.rewrite && !valid_match(text, &names) {
                            invalid_fallback.get_or_insert(id);
                            issues.push(json!({
                                "code":"validation_failed","field":"rules","profile_id":id,"retryable":false
                            }));
                            continue;
                        }
                        if fallback_source.is_none() {
                            fallback_source = Some(id);
                        }
                        if self.rewrite || self.has_multiple_sources() {
                            fallback.get_or_insert(rule);
                            break;
                        }
                    }
                    ordinary.push(rule);
                }
            }
            sources.insert(id, names);
            merge_source(&mut output, std::mem::take(input))?;
        }
        if let Some(id) = invalid_fallback.filter(|_| fallback.is_none()) {
            return Err(MethodError::new("core_error", "No valid MATCH fallback")
                .details(json!({"path":"rules","profileId":id})));
        }
        if sources.is_empty() && !self.sources.is_empty() {
            let field = issues
                .first()
                .and_then(|issue| issue["field"].as_str())
                .unwrap_or("content");
            return Err(MethodError::new("core_error", failures.join("; ")).details(
                json!({"path":field,"profileId":self.sources.first().map(|source| &source.id)}),
            ));
        }
        if self.sources.is_empty() && !self.overlay.is_empty() {
            output = serde_json::from_value(profile::parse(&self.overlay)?)
                .map_err(anyhow::Error::from)?;
            ordinary = match output.remove("rules") {
                Some(Value::Array(rules)) => rules,
                None | Some(Value::Null) => Vec::new(),
                _ => return Err(anyhow::anyhow!("rules must be a list").into()),
            };
        }
        let mut rules: Vec<_> = self.access_rules.iter().map(|rule| json!(rule)).collect();
        let mut used: HashSet<String> = sources
            .values()
            .flat_map(|source| {
                source
                    .outbounds
                    .values()
                    .chain(source.providers.values())
                    .cloned()
            })
            .collect();
        for route in &self.application_routes {
            if route.name.is_empty() {
                return Err(anyhow::anyhow!("Application route name is empty").into());
            }
            if let Some(builtin) = &route.builtin {
                let proxy = match builtin {
                    RouteBuiltin::Direct => "DIRECT",
                    RouteBuiltin::Reject => "REJECT",
                };
                let targets = SourceNames {
                    outbounds: HashMap::from([(route.name.clone(), proxy.to_owned())]),
                    ..SourceNames::default()
                };
                rules.push(json!(rewrite_rule(&route.rule, &targets)));
                continue;
            }
            let mut name = route.name.clone();
            while !used.insert(name.clone()) {
                name.push('_');
            }
            let mut proxies = Vec::new();
            let mut keywords = Map::new();
            let mut source_ids = Map::new();
            let mut ids = HashSet::new();
            for source in &route.sources {
                if let Some(group) = sources
                    .get(source.id.as_str())
                    .and_then(|names| names.groups.get(&source.group))
                {
                    if ids.insert(source.id.as_str()) {
                        proxies.push(group.clone());
                        source_ids.insert(group.clone(), json!(source.id));
                        if !source.keyword.trim().is_empty() {
                            keywords.insert(group.clone(), json!(source.keyword.trim()));
                        }
                    }
                }
            }
            if proxies.is_empty() {
                proxies.push("REJECT".to_owned());
            }
            let mut group = json!({"name":name, "type":"app-route", "hidden":true, "empty-fallback":"REJECT", "proxies":proxies});
            if !source_ids.is_empty() {
                group["app-route-source-ids"] = Value::Object(source_ids);
            }
            if !keywords.is_empty() {
                group["node-name-contains"] = Value::Object(keywords);
            }
            if !self.test_url.is_empty() {
                group["url"] = json!(self.test_url);
            }
            append_items(&mut output, "proxy-groups", vec![group])?;
            let targets = SourceNames {
                outbounds: HashMap::from([(route.name.clone(), name)]),
                ..SourceNames::default()
            };
            rules.push(json!(rewrite_rule(&route.rule, &targets)));
        }
        if !self.application_routes.is_empty()
            && output.get("find-process-mode") == Some(&json!("off"))
        {
            output.insert("find-process-mode".into(), json!("strict"));
        }
        rules.extend(ordinary);
        rules.extend(fallback);
        output.insert("rules".into(), Value::Array(rules));
        Ok(FusionResult {
            document: Value::Object(output),
            active_source_ids,
            fallback_source,
            issues,
        })
    }
}

impl Source {
    fn read(&self) -> Result<Map<String, Value>> {
        let document = if self.path.is_empty() {
            if self.yaml.trim().is_empty() {
                bail!("Profile has no YAML");
            }
            match self.format {
                Some(SourceFormat::ProxyList) => {
                    json!({"proxies":crate::links::decode_many(&self.yaml)?})
                }
                _ => profile::parse(&self.yaml)?,
            }
        } else {
            profile::merge_overlay(&self.path, &self.yaml)?
        };
        for key in [
            "proxy-providers",
            "rule-providers",
            "sub-rules",
            "dns",
            "sniffer",
            "tun",
        ] {
            if !document[key].is_null() && !document[key].is_object() {
                bail!("{key} must be a mapping");
            }
        }
        for key in ["proxies", "proxy-groups", "rules"] {
            if !document[key].is_null() && !document[key].is_array() {
                bail!("{key} must be a list");
            }
        }
        Ok(serde_json::from_value(document)?)
    }
}

fn scope_source(root: &mut Map<String, Value>, id: &str, qualify: bool) -> Result<SourceNames> {
    let prefix = if qualify {
        format!("flclash-{id}-")
    } else {
        String::new()
    };
    let mut names = SourceNames::default();
    let mut static_proxies = Vec::new();
    let mut groups = Vec::new();
    for (key, entries) in [
        ("proxies", &mut static_proxies),
        ("proxy-groups", &mut groups),
    ] {
        for item in root
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = item["name"]
                .as_str()
                .filter(|name| !name.is_empty())
                .context("Missing outbound name")?;
            let qualified = format!("{prefix}{name}");
            if names
                .outbounds
                .insert(name.to_owned(), qualified.clone())
                .is_some()
            {
                bail!("Duplicate outbound name {name:?}");
            }
            if key == "proxy-groups" {
                names.groups.insert(name.to_owned(), qualified);
            }
            entries.push(name.to_owned());
        }
    }
    for (key, aliases) in [
        ("proxy-providers", &mut names.providers),
        ("rule-providers", &mut names.rule_providers),
        ("sub-rules", &mut names.sub_rules),
    ] {
        if let Some(mapping) = root.get(key).and_then(Value::as_object) {
            aliases.extend(
                mapping
                    .keys()
                    .map(|name| (name.clone(), format!("{prefix}{name}"))),
            );
        }
    }
    if let Some(providers) = root
        .get_mut("proxy-providers")
        .and_then(Value::as_object_mut)
    {
        for provider in providers.values_mut().filter_map(Value::as_object_mut) {
            provider.insert("source-name-prefix".into(), json!(prefix));
        }
    }
    if !qualify {
        return Ok(names);
    }
    let global = !names.outbounds.contains_key("GLOBAL");
    let global_name = format!("{prefix}GLOBAL");
    if global {
        names
            .outbounds
            .insert("GLOBAL".to_owned(), global_name.clone());
    }
    static_proxies.sort();
    let mut providers: Vec<_> = names.providers.keys().cloned().collect();
    providers.sort();
    let outbound = |name: &str| scope_outbound_reference(&names.outbounds, &prefix, name);
    for node in root
        .get_mut("proxies")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        rewrite_fields(node, &["name", "dialer-proxy"], outbound);
        rewrite_servers(node, &names.outbounds, &["dns"]);
    }
    for group in root
        .get_mut("proxy-groups")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        scope_group(group, &names, &static_proxies, &providers, &prefix)?;
    }
    for (key, aliases) in [
        ("proxy-providers", &names.providers),
        ("rule-providers", &names.rule_providers),
    ] {
        if let Some(section) = root.get_mut(key).and_then(Value::as_object_mut) {
            rewrite_keys(section, aliases, |provider| {
                rewrite_fields(provider, &["proxy"], |name| {
                    let name = name.trim();
                    if name.eq_ignore_ascii_case("DIRECT") {
                        "DIRECT".to_owned()
                    } else {
                        outbound(name)
                    }
                });
                rewrite_fields(provider, &["dialer-proxy"], outbound);
                if key == "proxy-providers" && provider.is_object() {
                    if provider["override"].is_null() {
                        provider["override"] = json!({});
                    }
                    let existing = provider["override"]["additional-prefix"]
                        .as_str()
                        .unwrap_or("");
                    if provider["override"].is_object()
                        && (provider["override"]["additional-prefix"].is_null()
                            || provider["override"]["additional-prefix"].is_string())
                    {
                        provider["override"]["additional-prefix"] =
                            json!(format!("{prefix}{existing}"));
                    }
                    rewrite_fields(&mut provider["override"], &["dialer-proxy"], outbound);
                    for node in provider["payload"].as_array_mut().into_iter().flatten() {
                        rewrite_fields(node, &["dialer-proxy"], outbound);
                        rewrite_servers(node, &names.outbounds, &["dns"]);
                    }
                }
            });
        }
    }
    if let Some(rules) = root.get_mut("rules") {
        rewrite_strings(rules, |rule| rewrite_rule(rule, &names));
    }
    if let Some(sub_rules) = root.get_mut("sub-rules").and_then(Value::as_object_mut) {
        rewrite_keys(sub_rules, &names.sub_rules, |rules| {
            rewrite_strings(rules, |rule| rewrite_rule(rule, &names))
        });
    }
    for section in ["listeners", "tunnels"] {
        for item in root
            .get_mut(section)
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            rewrite_fields(item, &["proxy"], outbound);
        }
    }
    if let Some(ntp) = root.get_mut("ntp") {
        rewrite_fields(ntp, &["dialer-proxy"], outbound);
    }
    if let Some(dns) = root.get_mut("dns") {
        rewrite_dns(dns, &names);
    }
    for (key, fields) in [
        (
            "tun",
            &["route-address-set", "route-exclude-address-set"][..],
        ),
        (
            "sniffer",
            &[
                "force-domain",
                "skip-domain",
                "skip-src-address",
                "skip-dst-address",
            ][..],
        ),
    ] {
        if let Some(section) = root.get_mut(key) {
            rewrite_rule_sets(section, &names.rule_providers, fields);
        }
    }
    if global
        && root
            .values()
            .any(|value| has_reference(value, &global_name))
    {
        let proxies: Vec<_> = ["DIRECT", "REJECT"]
            .into_iter()
            .chain(
                static_proxies
                    .iter()
                    .chain(&groups)
                    .map(|name| lookup(&names.outbounds, name)),
            )
            .collect();
        append_items(
            root,
            "proxy-groups",
            vec![json!({"name":global_name,"type":"select","proxies":proxies})],
        )?;
    }
    Ok(names)
}

fn scope_group(
    group: &mut Value,
    names: &SourceNames,
    static_proxies: &[String],
    providers: &[String],
    prefix: &str,
) -> Result<()> {
    let all = group["include-all"] == true;
    let include_proxies = all || group["include-all-proxies"] == true;
    let mut members: Vec<String> = read_strings(&group["proxies"])?;
    if all || group["include-all-providers"] == true {
        group["use"] = json!(providers);
    }
    if include_proxies {
        let filter = group["filter"].as_str().unwrap_or("");
        if filter.is_empty() {
            members.extend_from_slice(static_proxies);
        } else {
            let filters = filter
                .split('`')
                .map(fancy_regex::Regex::new)
                .collect::<Result<Vec<_>, _>>()?;
            for name in static_proxies {
                for filter in &filters {
                    if filter.is_match(name)? {
                        members.push(name.clone());
                    }
                }
            }
        }
        if members.is_empty() && read_strings(&group["use"])?.is_empty() {
            members.push(
                group["empty-fallback"]
                    .as_str()
                    .unwrap_or("COMPATIBLE")
                    .to_owned(),
            );
        }
    }
    let outbound = |name: &str| scope_outbound_reference(&names.outbounds, prefix, name);
    group["proxies"] = json!(members
        .iter()
        .map(|name| outbound(name))
        .collect::<Vec<_>>());
    if let Some(providers) = group.get_mut("use") {
        rewrite_strings(providers, |name| {
            scope_reference(&names.providers, prefix, name)
        });
    }
    group["source-name-prefix"] = json!(prefix);
    rewrite_fields(
        group,
        &["name", "empty-fallback", "default-selected"],
        outbound,
    );
    if let Some(positions) = group.get_mut("use-position").and_then(Value::as_object_mut) {
        rewrite_keys(positions, &names.providers, |_| {});
    }
    let group = group
        .as_object_mut()
        .context("Proxy group must be a mapping")?;
    for field in [
        "include-all",
        "include-all-proxies",
        "include-all-providers",
    ] {
        group.remove(field);
    }
    Ok(())
}

fn rewrite_rule(rule: &str, names: &SourceNames) -> String {
    static NESTED: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i)(\(\s*RULE-SET\s*,\s*)([^,()]+?)(\s*[,\)])").unwrap()
    });
    let mut parts: Vec<_> = rule.split(',').map(str::trim).collect();
    let kind = parts[0].to_ascii_uppercase();
    let target = match kind.as_str() {
        "MATCH" => 1,
        "NOT" | "OR" | "AND" | "SUB-RULE" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX"
        | "PROCESS-PATH-REGEX" => parts.len() - 1,
        _ => 2,
    };
    if target == 0 || parts.get(target).is_none_or(|target| target.is_empty()) {
        return rule.to_owned();
    }
    parts[0] = &kind;
    let targets = if kind == "SUB-RULE" {
        &names.sub_rules
    } else {
        &names.outbounds
    };
    parts[target] = lookup(targets, parts[target]);
    match kind.as_str() {
        "MATCH" => parts[..=target].join(","),
        "SUB-RULE" if target == 1 => parts.join(","),
        "RULE-SET" => {
            parts[1] = lookup(&names.rule_providers, parts[1]);
            parts.join(",")
        }
        "AND" | "OR" | "NOT" | "SUB-RULE" => {
            let payload = parts[1..target].join(",");
            let payload = NESTED.replace_all(&payload, |caps: &regex::Captures| {
                format!(
                    "{}{}{}",
                    &caps[1],
                    lookup(&names.rule_providers, &caps[2]),
                    &caps[3]
                )
            });
            format!("{kind},{payload},{}", parts[target])
        }
        _ => parts.join(","),
    }
}

fn is_match_rule(rule: &str) -> bool {
    rule.split(',')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("MATCH")
}

fn valid_match(rule: &str, names: &SourceNames) -> bool {
    let Some((_, target)) = rule.split_once(',') else {
        return false;
    };
    builtin_outbound(target) || names.outbounds.values().any(|name| name == target)
}

fn builtin_outbound(name: &str) -> bool {
    matches!(
        name,
        "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS" | "PASS-RULE"
    )
}

fn validate_source_group_refs(document: &Value, names: &SourceNames) -> protocol::Result<()> {
    let outbounds: HashSet<_> = names.outbounds.values().map(String::as_str).collect();
    let providers: HashSet<_> = names.providers.values().map(String::as_str).collect();
    for group in document["proxy-groups"].as_array().into_iter().flatten() {
        if group["type"] == "app-route" {
            return Err(MethodError::new(
                "unsupported_config",
                "Application route groups are generated from enabled profile sources",
            )
            .details(json!({"path":"proxy-groups.app-route","value":"app-route"})));
        }
        let missing_outbound = group["proxies"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|name| !outbounds.contains(name) && !builtin_outbound(name));
        let missing_provider = group["use"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|name| !providers.contains(name));
        if missing_outbound || missing_provider {
            return Err(MethodError::new(
                "core_error",
                "Group references an unknown source member",
            )
            .details(json!({"path":"proxy-groups"})));
        }
    }
    Ok(())
}

fn rewrite_dns(dns: &mut Value, names: &SourceNames) {
    rewrite_servers(dns, &names.outbounds, DNS_SERVERS);
    for key in ["nameserver-policy", "proxy-server-nameserver-policy"] {
        if let Some(policy) = dns.get_mut(key).and_then(Value::as_object_mut) {
            *policy = std::mem::take(policy)
                .into_iter()
                .map(|(key, mut server)| {
                    rewrite_strings(&mut server, |server| {
                        rewrite_server(server, &names.outbounds)
                    });
                    (rewrite_rule_set(&key, &names.rule_providers), server)
                })
                .collect();
        }
    }
    if dns["fake-ip-filter-mode"] == "rule" {
        let rules = SourceNames {
            rule_providers: names.rule_providers.clone(),
            ..SourceNames::default()
        };
        if let Some(filter) = dns.get_mut("fake-ip-filter") {
            rewrite_strings(filter, |rule| rewrite_rule(rule, &rules));
        }
    } else {
        rewrite_rule_sets(dns, &names.rule_providers, &["fake-ip-filter"]);
    }
    if let Some(filter) = dns.get_mut("fallback-filter") {
        rewrite_rule_sets(filter, &names.rule_providers, &["domain", "ipcidr"]);
    }
}

fn rewrite_rule_sets(value: &mut Value, names: &Names, fields: &[&str]) {
    for field in fields {
        if let Some(value) = value.get_mut(field) {
            rewrite_strings(value, |name| rewrite_rule_set(name, names));
        }
    }
}

fn rewrite_rule_set(value: &str, names: &Names) -> String {
    let Some((kind, tail)) = value
        .split_once(':')
        .filter(|(kind, _)| kind.eq_ignore_ascii_case("rule-set"))
    else {
        return value.to_owned();
    };
    let (targets, suffix) = tail.split_once(':').unwrap_or((tail, ""));
    let targets = targets
        .split(',')
        .map(|name| lookup(names, name))
        .collect::<Vec<_>>()
        .join(",");
    if suffix.is_empty() {
        format!("{kind}:{targets}")
    } else {
        format!("{kind}:{targets}:{suffix}")
    }
}

fn rewrite_servers(value: &mut Value, names: &Names, fields: &[&str]) {
    for field in fields {
        if let Some(value) = value.get_mut(field) {
            rewrite_strings(value, |server| rewrite_server(server, names));
        }
    }
}

fn rewrite_server(server: &str, names: &Names) -> String {
    let (head, fragment) = server
        .split_once('#')
        .map_or((server, None), |(head, fragment)| (head, Some(fragment)));
    let mut output = head.to_owned();
    if let Some((scheme, tail)) = head.split_once("://").filter(|(scheme, _)| {
        matches!(
            scheme.to_ascii_lowercase().as_str(),
            "ts" | "tailscale" | "et" | "easytier"
        )
    }) {
        let split = tail.find(['/', '?']).unwrap_or(tail.len());
        let (name, path) = tail.split_at(split);
        if let Some(name) = names.get(&percent_decode(name)) {
            output = format!("{scheme}://{name}{path}");
        }
    }
    if let Some(fragment) = fragment {
        output.push('#');
        let mut url = url::Url::parse("https://localhost").unwrap();
        let parts = fragment.split('&').map(|part| {
            let decoded = percent_decode(part);
            if let Some(name) = names.get(&decoded).filter(|_| !decoded.contains('=')) {
                url.set_fragment(Some(name));
                url.fragment().unwrap_or("").to_owned()
            } else {
                part.to_owned()
            }
        });
        output.push_str(&parts.collect::<Vec<_>>().join("&"));
    }
    output
}

fn percent_decode(text: &str) -> String {
    let escaped_plus = text.replace('+', "%2B").replace('=', "%3D");
    url::form_urlencoded::parse(escaped_plus.as_bytes())
        .next()
        .map_or_else(String::new, |(key, _)| key.into_owned())
}

fn rewrite_fields(value: &mut Value, fields: &[&str], rewrite: impl Fn(&str) -> String) {
    for field in fields {
        if let Some(value) = value.get_mut(field) {
            if let Some(name) = value.as_str() {
                *value = json!(rewrite(name));
            }
        }
    }
}

fn rewrite_keys(
    entries: &mut Map<String, Value>,
    names: &Names,
    mut visit: impl FnMut(&mut Value),
) {
    *entries = std::mem::take(entries)
        .into_iter()
        .map(|(key, mut value)| {
            visit(&mut value);
            (lookup(names, &key).to_owned(), value)
        })
        .collect();
}

fn rewrite_strings(value: &mut Value, rewrite: impl Fn(&str) -> String) {
    let rewrite = |value: &mut Value| {
        if let Some(text) = value.as_str() {
            *value = json!(rewrite(text));
        }
    };
    if let Some(items) = value.as_array_mut() {
        items.iter_mut().for_each(rewrite);
    } else {
        rewrite(value);
    }
}

fn lookup<'a>(names: &'a Names, name: &'a str) -> &'a str {
    names.get(name).map_or(name, String::as_str)
}

fn scope_reference(names: &Names, prefix: &str, name: &str) -> String {
    names
        .get(name)
        .map_or_else(|| format!("{prefix}{name}"), String::clone)
}

fn scope_outbound_reference(names: &Names, prefix: &str, name: &str) -> String {
    match name {
        "" | "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE" => {
            lookup(names, name).to_owned()
        }
        _ => scope_reference(names, prefix, name),
    }
}

fn read_strings(value: &Value) -> Result<Vec<String>> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    Ok(serde_json::from_value(value.clone())?)
}

fn has_reference(value: &Value, reference: &str) -> bool {
    match value {
        Value::String(text) => text.contains(reference),
        Value::Array(values) => values.iter().any(|value| has_reference(value, reference)),
        Value::Object(values) => values.values().any(|value| has_reference(value, reference)),
        _ => false,
    }
}

fn append_items(root: &mut Map<String, Value>, key: &str, items: Vec<Value>) -> Result<()> {
    if !items.is_empty() {
        let current = root.entry(key).or_insert_with(|| json!([]));
        if current.is_null() {
            *current = json!([]);
        }
        current
            .as_array_mut()
            .with_context(|| format!("{key} must be a list"))?
            .extend(items);
    }
    Ok(())
}

fn merge_source(output: &mut Map<String, Value>, input: Map<String, Value>) -> Result<()> {
    for (key, value) in input {
        if value.is_null() {
            continue;
        }
        match (key.as_str(), value) {
            ("proxies" | "proxy-groups", Value::Array(items)) => append_items(output, &key, items)?,
            (
                "proxy-providers" | "rule-providers" | "sub-rules" | "hosts",
                Value::Object(incoming),
            ) => {
                let current = output.entry(key).or_insert_with(|| json!({}));
                if let Some(current) = current.as_object_mut() {
                    merge_mapping(current, incoming, false);
                }
            }
            ("dns", Value::Object(incoming)) => {
                let current = output.entry(key).or_insert_with(|| json!({}));
                merge_dns(current.as_object_mut().unwrap(), incoming);
            }
            (_, value) => {
                output.entry(key).or_insert(value);
            }
        }
    }
    Ok(())
}

fn merge_dns(current: &mut Map<String, Value>, incoming: Map<String, Value>) {
    let previous = current
        .get("fake-ip-filter-mode")
        .and_then(Value::as_str)
        .filter(|mode| !mode.is_empty());
    let incoming_mode = incoming
        .get("fake-ip-filter-mode")
        .and_then(Value::as_str)
        .filter(|mode| !mode.is_empty())
        .unwrap_or("blacklist");
    let current_mode = previous
        .unwrap_or_else(|| {
            if current
                .get("fake-ip-filter")
                .is_some_and(|value| !value.is_null())
            {
                "blacklist"
            } else {
                incoming_mode
            }
        })
        .to_owned();
    let same_mode = current_mode == incoming_mode;
    if !same_mode {
        current
            .entry("fake-ip-filter-mode")
            .or_insert_with(|| json!(&current_mode));
    }
    for (key, value) in incoming {
        if value.is_null() || (key == "fake-ip-filter" && !same_mode) {
            continue;
        }
        if let Some(previous) = current.get_mut(&key).filter(|value| !value.is_null()) {
            match (previous, value) {
                (Value::Object(previous), Value::Object(value)) => {
                    merge_mapping(previous, value, key == "fallback-filter")
                }
                (Value::Array(previous), Value::Array(value))
                    if key == "fake-ip-filter" || DNS_SERVERS.contains(&key.as_str()) =>
                {
                    union(previous, value)
                }
                _ => {}
            }
        } else {
            current.insert(key, value);
        }
    }
}

fn merge_mapping(
    current: &mut Map<String, Value>,
    incoming: Map<String, Value>,
    merge_lists: bool,
) {
    for (key, value) in incoming {
        if value.is_null() {
            continue;
        }
        if let Some(previous) = current.get_mut(&key).filter(|value| !value.is_null()) {
            if let (true, Value::Array(previous), Value::Array(value)) =
                (merge_lists, previous, value)
            {
                union(previous, value);
            }
        } else {
            current.insert(key, value);
        }
    }
}

fn union(current: &mut Vec<Value>, incoming: Vec<Value>) {
    let mut seen = HashSet::new();
    current.extend(incoming);
    current.retain(|item| {
        item.as_str()
            .is_none_or(|text| seen.insert(text.to_owned()))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = r#"
mode: rule
proxies:
  - {name: "hk node", type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: exit, type: select, include-all: true, filter: "^hk node$"}
proxy-providers:
  nodes:
    type: file
    path: first.yaml
    override:
      additional-prefix: local-
rule-providers:
  site: {type: inline, behavior: domain, payload: [first.example]}
sub-rules:
  sub: ["RULE-SET,site,exit", "MATCH,DIRECT"]
rules:
  - "SUB-RULE,(NETWORK,TCP),sub"
  - "SUB-RULE,sub"
  - "AND,((RULE-SET,site),(NETWORK,TCP)),exit"
  - "MATCH,exit"
  - "DOMAIN,unreachable.example,DIRECT"
dns:
  nameserver: ["https://1.1.1.1/dns-query#hk%20node"]
  nameserver-policy:
    "rule-set:site": ["https://1.1.1.1/dns-query#exit"]
  fake-ip-filter: [first.example]
"#;

    const SECOND: &str = r#"
mode: direct
proxies:
  - {name: "hk node", type: socks5, server: 127.0.0.1, port: 2080}
proxy-groups:
  - {name: exit, type: select, proxies: ["hk node"]}
rules:
  - "DOMAIN,second.example,exit"
  - "MATCH,DIRECT"
dns:
  nameserver: ["https://9.9.9.9/dns-query#exit"]
  fake-ip-filter-mode: rule
  fake-ip-filter: ["MATCH,fake-ip"]
"#;

    #[test]
    fn fused_sources_keep_their_dns_and_routing_references() {
        let base = json!({"sources":[{"id":17,"yaml":FIRST},{"id":42,"yaml":SECOND}]});
        let document = profile::merge(&base, std::path::Path::new("")).unwrap();
        assert_eq!(document["mode"], "rule");
        assert_eq!(
            document["rules"],
            json!([
                "SUB-RULE,(NETWORK,TCP),flclash-17-sub",
                "SUB-RULE,flclash-17-sub",
                "AND,((RULE-SET,flclash-17-site),(NETWORK,TCP)),flclash-17-exit",
                "DOMAIN,second.example,flclash-42-exit",
                "MATCH,flclash-17-exit"
            ])
        );
        assert_eq!(
            document["sub-rules"]["flclash-17-sub"][0],
            "RULE-SET,flclash-17-site,flclash-17-exit"
        );
        assert_eq!(
            document["proxy-groups"][0]["proxies"],
            json!(["flclash-17-hk node"])
        );
        assert_eq!(
            document["proxy-groups"][0]["use"],
            json!(["flclash-17-nodes"])
        );
        assert_eq!(
            document["proxy-groups"][1]["proxies"],
            json!(["flclash-42-hk node"])
        );
        assert_eq!(
            document["proxy-providers"]["flclash-17-nodes"]["override"]["additional-prefix"],
            "flclash-17-local-"
        );
        assert_eq!(
            document["dns"]["nameserver"],
            json!([
                "https://1.1.1.1/dns-query#flclash-17-hk%20node",
                "https://9.9.9.9/dns-query#flclash-42-exit"
            ])
        );
        assert_eq!(
            document["dns"]["nameserver-policy"]["rule-set:flclash-17-site"][0],
            "https://1.1.1.1/dns-query#flclash-17-exit"
        );
        assert_eq!(document["dns"]["fake-ip-filter-mode"], "blacklist");
        assert_eq!(document["dns"]["fake-ip-filter"], json!(["first.example"]));
    }

    const PROVIDER_ONLY: &str = r#"
proxies:
  - {name: front, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: flclash-0007-front, type: socks5, server: 127.0.0.1, port: 1082}
proxy-providers:
  flclash-0007-feed:
    type: file
    path: ./nodes.yaml
    source-name-prefix: flclash-42-
    override: {additional-prefix: flclash-0007-node-}
"#;

    #[test]
    fn provider_scope_keeps_single_source_names_literal() {
        let yaml = format!("{PROVIDER_ONLY}rules: ['MATCH,front']");
        let base = json!({"sources":[{"id":"0007","yaml":yaml}]});
        let doc = profile::merge(&base, std::path::Path::new("")).unwrap();
        let provider = &doc["proxy-providers"]["flclash-0007-feed"];

        assert!(doc["proxy-groups"].is_null());
        assert_eq!(
            provider["override"]["additional-prefix"],
            "flclash-0007-node-"
        );
        assert_eq!(provider["source-name-prefix"], "");
    }

    #[test]
    fn provider_scope_survives_qualification_without_authored_groups() {
        for target in ["front", "GLOBAL"] {
            let yaml = format!("{PROVIDER_ONLY}rules: ['MATCH,{target}']");
            let source = json!({"id":"0007","yaml":yaml});
            let base = json!({"sources":[source, {"id":"1","yaml":"rules: ['MATCH,DIRECT']"}]});
            let doc = profile::merge(&base, std::path::Path::new("")).unwrap();
            let provider = &doc["proxy-providers"]["flclash-0007-flclash-0007-feed"];

            if target == "GLOBAL" {
                assert_eq!(doc["proxy-groups"][0]["name"], "flclash-0007-GLOBAL");
            } else {
                assert!(doc["proxy-groups"].is_null());
            }
            assert_eq!(provider["source-name-prefix"], "flclash-0007-");
        }
    }

    #[test]
    fn rewrite_qualifies_a_single_source_provider() {
        let yaml = format!("{PROVIDER_ONLY}rules: ['MATCH,front']");
        let reply = build_rewrite(&json!({"sources":[{"id":"0007","yaml":yaml}]}), false).unwrap();
        let provider = &reply["document"]["proxy-providers"]["flclash-0007-flclash-0007-feed"];

        assert_eq!(provider["source-name-prefix"], "flclash-0007-");
    }

    #[test]
    fn display_names_do_not_enter_the_compiled_rules() {
        let yaml = "name: 港湾\nprofile-name: fallback\nprofile:\n  name: alternate\n  title: title\n  store-selected: true\nrules: ['MATCH,DIRECT']";
        let base = json!({"sources":[{"id":"7","yaml":yaml}]});
        for offline in [false, true] {
            let reply = build_rewrite(&base, offline).unwrap();
            let document = &reply["document"];
            assert!(document.get("name").is_none());
            assert!(document.get("profile-name").is_none());
            assert_eq!(document["profile"], json!({"store-selected":true}));
            assert_eq!(document["rules"], json!(["MATCH,DIRECT"]));
        }
    }

    #[test]
    fn provider_fetch_routes_use_the_same_names_after_fusion() {
        let yaml = r#"
proxies:
  - {name: transit, type: socks5, server: 127.0.0.1, port: 1080}
proxy-providers:
  feed: {type: http, url: 'https://feeds.example.invalid/nodes', proxy: ' direct '}
rule-providers:
  direct-rules: {type: http, behavior: classical, url: 'https://feeds.example.invalid/rules', proxy: ' DiReCt '}
  named-rules: {type: http, behavior: classical, url: 'https://feeds.example.invalid/rules', proxy: ' transit '}
rules: ['MATCH,DIRECT']
"#;
        let reply = build_rewrite(&json!({"sources":[{"id":"7","yaml":yaml}]}), false).unwrap();
        let document = &reply["document"];
        assert_eq!(
            document["proxy-providers"]["flclash-7-feed"]["proxy"],
            "DIRECT"
        );
        assert_eq!(
            document["rule-providers"]["flclash-7-direct-rules"]["proxy"],
            "DIRECT"
        );
        assert_eq!(
            document["rule-providers"]["flclash-7-named-rules"]["proxy"],
            "flclash-7-transit"
        );
    }

    #[test]
    fn one_valid_source_keeps_its_namespace_when_a_peer_is_unavailable() {
        let mut base = json!({"sources":[{"id":17,"yaml":""},{"id":42,"yaml":SECOND}]});
        let document = profile::merge(&base, std::path::Path::new("")).unwrap();
        assert_eq!(document["proxy-groups"][0]["name"], "flclash-42-exit");
        base["sources"][1]["yaml"] = json!("invalid: [");
        assert!(profile::merge(&base, std::path::Path::new("")).is_err());
        base["sources"][1] = json!({"id":17,"yaml":SECOND});
        assert!(profile::merge(&base, std::path::Path::new(""))
            .unwrap_err()
            .to_string()
            .contains("Duplicate fusion source"));
    }

    #[test]
    fn fused_sources_keep_unresolved_group_edges_local() {
        let first = r#"
proxies:
  - {name: primary, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: flclash-42-exit}
proxy-groups:
  - name: local
    type: select
    proxies: [primary, flclash-42-exit, DIRECT]
    use: [nodes, flclash-42-nodes]
    default-selected: flclash-42-exit
    empty-fallback: REJECT
proxy-providers:
  nodes: {type: file, path: first.yaml, proxy: flclash-42-exit}
"#;
        let second = r#"
proxy-groups:
  - {name: exit, type: select, proxies: [DIRECT]}
proxy-providers:
  nodes: {type: file, path: second.yaml, proxy: DIRECT}
"#;
        let base = json!({"sources":[{"id":17,"yaml":first},{"id":42,"yaml":second}]});
        let document = profile::merge(&base, std::path::Path::new("")).unwrap();
        let local = &document["proxy-groups"][0];
        assert_eq!(
            local["proxies"],
            json!(["flclash-17-primary", "flclash-17-flclash-42-exit", "DIRECT"])
        );
        assert_eq!(
            local["use"],
            json!(["flclash-17-nodes", "flclash-17-flclash-42-nodes"])
        );
        assert_eq!(local["default-selected"], "flclash-17-flclash-42-exit");
        assert_eq!(local["empty-fallback"], "REJECT");
        assert_eq!(
            document["proxies"][0]["dialer-proxy"],
            "flclash-17-flclash-42-exit"
        );
        assert_eq!(
            document["proxy-providers"]["flclash-17-nodes"]["proxy"],
            "flclash-17-flclash-42-exit"
        );
        assert_eq!(
            document["proxy-providers"]["flclash-42-nodes"]["proxy"],
            "DIRECT"
        );
    }

    #[test]
    fn application_route_source_map_preserves_decimal_ids_and_skips_reject() {
        let base = json!({
            "sources":[{"id":"0007","yaml":FIRST},{"id":"7","yaml":SECOND}],
            "application-routes":[
                {
                    "name":"app", "rule":"PROCESS-NAME,chat,app",
                    "sources":[{"id":"7","group":"exit"},{"id":"0007","group":"exit"}]
                },
                {
                    "name":"unmatched", "rule":"PROCESS-NAME,other,unmatched",
                    "sources":[{"id":"7","group":"missing"}]
                }
            ]
        });
        let document = profile::merge(&base, std::path::Path::new("")).unwrap();
        let groups = document["proxy-groups"].as_array().unwrap();
        let group = groups.iter().find(|group| group["name"] == "app").unwrap();
        assert_eq!(
            group["proxies"],
            json!(["flclash-7-exit", "flclash-0007-exit"])
        );
        assert_eq!(
            group["app-route-source-ids"],
            json!({"flclash-7-exit":"7", "flclash-0007-exit":"0007"})
        );
        let unmatched = groups
            .iter()
            .find(|group| group["name"] == "unmatched")
            .unwrap();
        assert_eq!(unmatched["proxies"], json!(["REJECT"]));
        assert!(unmatched.get("app-route-source-ids").is_none());
    }

    #[test]
    fn single_source_application_route_preview_preserves_rules_and_keywords() {
        let base = json!({
            "sources":[{"id":42,"yaml":SECOND}],
            "access-rules":["PROCESS-NAME,bypass,DIRECT"],
            "application-routes":[{
                "name":"exit", "rule":"PROCESS-NAME,chat,exit",
                "sources":[{"id":42,"group":"exit","keyword":" hk node "},{"id":3,"group":"missing"}]
            }]
        });
        let document = profile::merge(&base, std::path::Path::new("")).unwrap();
        assert_eq!(document["rules"][0], "PROCESS-NAME,bypass,DIRECT");
        assert_eq!(document["rules"][1], "PROCESS-NAME,chat,exit_");
        assert_eq!(
            document["proxy-groups"][1],
            json!({
                "name":"exit_", "type":"app-route", "hidden":true, "empty-fallback":"REJECT",
                "proxies":["exit"], "node-name-contains":{"exit":"hk node"},
                "app-route-source-ids":{"exit":"42"}
            })
        );
    }
}
