use crate::{
    core::{Core, State},
    engine::Engine,
    profile,
    protocol::{self, MethodError},
    provider_cache::{self, PathsByProvider, ProviderCache},
};
use anyhow::{bail, Context, Result};
use meow_config::raw;
use meow_rules::{mrs_parser, ParserContext};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs::File,
    io::{Cursor, ErrorKind, Read},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

pub fn normalize_tracker(tracker: &mut Value) {
    let metadata = &mut tracker["metadata"];
    if !metadata.is_object() {
        return;
    }
    for field in ["sourcePort", "destinationPort"] {
        if let Some(port) = metadata[field].as_u64() {
            metadata[field] = json!(port.to_string());
        }
    }
    if let Some(mode) = metadata["dnsMode"].as_str() {
        let mode = match mode.to_ascii_lowercase().as_str() {
            "fakeip" | "fake-ip" => "fake-ip",
            "redirhost" | "redir-host" => "redir-host",
            "hosts" => "hosts",
            _ => "normal",
        };
        metadata["dnsMode"] = json!(mode);
    }
}

pub fn validate_proxy_message(value: &Value) -> String {
    let result = (|| -> Result<()> {
        if let Some((path, _)) = unsupported_proxy_option(value) {
            bail!("Unsupported proxy option {path}");
        }
        let map: HashMap<String, Value> = serde_json::from_value(value.clone())?;
        let parsed =
            meow_config::proxy_parser::parse_proxy(&map, false).map_err(anyhow::Error::msg)?;
        if let Some(name) = value["name"].as_str() {
            if parsed.name() != name {
                bail!(
                    "Unsupported outbound alias {name:?}: this backend exposes {:?}",
                    parsed.name()
                );
            }
        }
        Ok(())
    })();
    result
        .err()
        .map(|error| format!("{error:#}"))
        .unwrap_or_default()
}

fn unsupported_proxy_option(value: &Value) -> Option<(String, Value)> {
    unsupported_proxy_options(value).into_iter().next()
}

fn unsupported_proxy_options(value: &Value) -> Vec<(String, Value)> {
    let mut options = Vec::new();
    if value["reality-opts"]["short-id"].is_number() {
        options.push((
            "reality-opts.short-id (quote its original literal)".into(),
            value["reality-opts"]["short-id"].clone(),
        ));
    }
    for key in ["tfo", "mptcp", "interface-name", "routing-mark"] {
        if value.get(key).is_some_and(|value| !inert(value)) {
            options.push((key.into(), value[key].clone()));
        }
    }
    if value["type"] == "vmess" && value["alterId"].as_u64().unwrap_or(0) > 0 {
        options.push(("alterId".into(), value["alterId"].clone()));
    }
    for block in ["smux", "mux"] {
        for key in ["statistic", "brutal-opts"] {
            if value[block].get(key).is_some_and(|value| !inert(value)) {
                options.push((format!("{block}.{key}"), value[block][key].clone()));
            }
        }
    }
    if value["type"] != "ss" && value.get("plugin").is_some_and(|value| !inert(value)) {
        options.push(("plugin".into(), value["plugin"].clone()));
    }
    options
}

pub fn validate_filter_message(value: &Value) -> String {
    let Some(filter) = value.as_str() else {
        return "Expected a string filter".into();
    };
    filter
        .split(char::from(96))
        .find_map(|part| {
            fancy_regex::Regex::new(part)
                .err()
                .map(|error| error.to_string())
        })
        .unwrap_or_default()
}

fn inert(value: &Value) -> bool {
    value.is_null()
        || value == &json!(false)
        || value == &json!(0)
        || value == &json!("")
        || value.as_array().is_some_and(Vec::is_empty)
        || value.as_object().is_some_and(serde_json::Map::is_empty)
}

fn unsupported(path: &str, value: &Value) -> MethodError {
    MethodError::new(
        "unsupported_config",
        format!(
            "{} {} does not implement {path}",
            crate::ENGINE,
            crate::ENGINE_VERSION
        ),
    )
    .details(json!({"path":path,"value":value}))
}

#[derive(Default)]
struct UnsupportedOptions {
    first: Option<MethodError>,
    paths: Vec<String>,
    count: usize,
}

impl UnsupportedOptions {
    fn record(&mut self, path: &str, value: &Value) {
        if self.first.is_none() {
            self.first = Some(unsupported(path, value));
        }
        self.count += 1;
        if self.paths.len() < 128 {
            self.paths.push(path.to_owned());
        }
    }

    fn finish(self) -> protocol::Result<()> {
        let Some(mut error) = self.first else {
            return Ok(());
        };
        error.details["unsupported-paths"] = json!(self.paths);
        error.details["unsupported-path-count"] = json!(self.count);
        error.details["unsupported-paths-truncated"] = json!(self.count > 128);
        Err(error)
    }
}

pub fn validate(document: &Value) -> protocol::Result<()> {
    protocol::object(document)?;
    crate::socket_policy::validate(document)?;
    crate::dns_http3::validate(document)?;
    crate::direct_dns::validate(document)?;
    let effective = profile::runtime_document(
        document,
        false,
        cfg!(any(target_os = "android", target_env = "ohos")),
    )?;
    let raw = meow_config::parse_raw_yaml(
        &serde_saphyr::to_string(&effective).map_err(anyhow::Error::from)?,
    )?;
    let schema = serde_json::to_value(raw::RawConfig::default()).map_err(anyhow::Error::from)?;
    let mut unsupported_options = UnsupportedOptions::default();
    for (key, value) in document.as_object().unwrap() {
        let wrapper_owned = matches!(
            key.as_str(),
            "redir-port"
                | "lan-allowed-ips"
                | "lan-disallowed-ips"
                | "external-controller-cors"
                | "tls"
                | "ntp"
                | "geodata-mode"
        );
        if (schema.get(key).is_some() && !wrapper_owned)
            || key.starts_with("x-")
            || key.ends_with("-anchor")
            || inert(value)
            || crate::legacy_defaults::accepts(document, key, value)
        {
            continue;
        }
        let accepted = match key.as_str() {
            "geo-auto-update"
            | "geo-update-interval"
            | "geox-url"
            | "global-ua"
            | "skip-cert-verify"
            | "test-url"
            | "profile"
            | "interface-name" => true,
            "find-process-mode" => matches!(value.as_str(), Some("off" | "strict" | "always")),
            "unified-delay" | "tcp-concurrent" => value.as_bool() == Some(true),
            "keep-alive-interval" | "keep-alive-idle" | "disable-keep-alive" => true,
            "geodata-loader" => matches!(value.as_str(), Some("memconservative" | "standard")),
            "geodata-mode" => value.as_bool() == Some(false),
            "ntp" | "iptables" => value["enable"].as_bool() != Some(true),
            _ => false,
        };
        if !accepted {
            unsupported_options.record(key, value);
        }
    }
    if let Some(dns) = document["dns"].as_object() {
        let empty: raw::RawDns = serde_json::from_value(json!({})).map_err(anyhow::Error::from)?;
        let supported = serde_json::to_value(empty).map_err(anyhow::Error::from)?;
        for (key, value) in dns {
            if (supported.get(key).is_some() && key != "respect-rules")
                || crate::direct_dns::supported_field(key)
                || inert(value)
            {
                continue;
            }
            let equivalent = matches!(
                (key.as_str(), value.as_str()),
                ("cache-algorithm", Some("lru"))
            ) || key == "cache-max-size" && value.as_u64() == Some(4096)
                || key == "fake-ip-ttl" && value.as_u64() == Some(1)
                || key == "ipv6-timeout" && value.as_u64() == Some(100)
                || key == "prefer-h3"
                || key == "ipv6";
            if !equivalent {
                unsupported_options.record(&format!("dns.{key}"), value);
            }
        }
        if let Some(filter) = dns.get("fallback-filter").and_then(Value::as_object) {
            for (key, value) in filter {
                if !["geoip", "geoip-code", "ipcidr", "domain"].contains(&key.as_str())
                    && !inert(value)
                {
                    unsupported_options.record(&format!("dns.fallback-filter.{key}"), value);
                }
            }
        }
    }
    if let Some(tun) = document["tun"].as_object() {
        crate::tun_routes::validate(document)?;
        let schema = serde_json::to_value(raw::RawTun::default()).map_err(anyhow::Error::from)?;
        for (key, value) in tun {
            if schema.get(key).is_none()
                && !inert(value)
                && !crate::legacy_defaults::accepts(document, &format!("tun.{key}"), value)
            {
                unsupported_options.record(&format!("tun.{key}"), value);
            }
            if [
                "strict-route",
                "auto-redirect",
                "endpoint-independent-nat",
                "mtu-v6",
                "include-uid",
                "exclude-uid",
            ]
            .contains(&key.as_str())
                && !inert(value)
            {
                unsupported_options.record(&format!("tun.{key}"), value);
            }
        }
    }
    if cfg!(any(target_os = "android", target_env = "ohos"))
        && document["interface-name"]
            .as_str()
            .is_some_and(|name| !name.is_empty())
    {
        unsupported_options.record("interface-name", &document["interface-name"]);
    }
    if let Some(providers) = document["proxy-providers"].as_object() {
        for (name, provider) in providers {
            let identity = &provider["age-secret-key"];
            if !identity.is_null()
                && !identity.as_str().is_some_and(|identity| {
                    identity.is_empty() || flclash_profile_codec::valid_age_identity(identity)
                })
            {
                unsupported_options.record(
                    &format!("proxy-providers.{name}.age-secret-key"),
                    &json!("<redacted>"),
                );
            }
            if let Some(overrides) = provider["override"].as_object() {
                for (key, value) in overrides {
                    if !(value.is_null()
                        || key == "dialer-proxy"
                        || (key == "additional-prefix" && value.is_string()))
                    {
                        unsupported_options
                            .record(&format!("proxy-providers.{name}.override.{key}"), value);
                    }
                }
            }
        }
    }
    if let Some(listeners) = document["listeners"].as_array() {
        for (index, listener) in listeners.iter().enumerate() {
            for key in [
                "shadow-tls",
                "res-tls",
                "jls-config",
                "kcp-tun",
                "mux-option",
                "users",
                "authentication",
            ] {
                if let Some(value) = listener.get(key).filter(|value| !inert(value)) {
                    unsupported_options.record(&format!("listeners[{index}].{key}"), value);
                }
            }
            if !matches!(
                listener["type"].as_str(),
                Some("http" | "socks" | "socks5" | "mixed" | "tproxy" | "shadowsocks")
            ) {
                unsupported_options.record(&format!("listeners[{index}].type"), &listener["type"]);
            }
        }
    }
    if let Some(proxies) = &raw.proxies {
        for proxy in proxies {
            let name = proxy.get("name").and_then(Value::as_str).unwrap_or("");
            let value = serde_json::to_value(proxy).map_err(anyhow::Error::from)?;
            for (path, value) in unsupported_proxy_options(&value) {
                unsupported_options.record(&format!("proxies.{name}.{path}"), &value);
            }
        }
    }
    unsupported_options.finish()?;
    let mut names = HashSet::new();
    if let Some(proxies) = &raw.proxies {
        for proxy in proxies {
            let name = proxy.get("name").and_then(Value::as_str).unwrap_or("");
            if !names.insert(name) {
                return Err(MethodError::new(
                    "core_error",
                    format!("Duplicate proxy name: {name}"),
                ));
            }
            let error =
                validate_proxy_message(&serde_json::to_value(proxy).map_err(anyhow::Error::from)?);
            if !error.is_empty() {
                return Err(MethodError::new(
                    "core_error",
                    format!("Proxy {name:?}: {error}"),
                ));
            }
        }
    }
    meow_config::validate_named_listeners(&raw)?;
    meow_config::parse_tun_config(raw.tun.as_ref(), raw.max_connections, raw.fake_ip_range())?;
    Ok(())
}

pub fn runtime_options(document: &mut Value) -> Result<()> {
    if document["tun"].get("stack").is_some() {
        tracing::warn!(
            "meow-rs uses the lwIP TUN stack; the saved Mihomo stack name does not select a different implementation"
        );
    }
    if let Some(name) = document["interface-name"]
        .as_str()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
    {
        if document["tun"].is_object() {
            document["tun"]["outbound-interface"] = json!(name);
        }
    }
    if let Some(stored) = document["profile"]["store-fake-ip"].as_bool() {
        if !document["dns"].is_object() {
            document["dns"] = json!({});
        }
        document["dns"]["store-fake-ip"] = json!(stored);
    }
    if let Some(ipv6) = document["dns"]["ipv6"].as_bool() {
        document["ipv6"] = json!(ipv6);
    }
    provider_user_agent(document);
    Ok(())
}

fn provider_user_agent(document: &mut Value) {
    if let Some(ua) = document["global-ua"].as_str().map(str::to_owned) {
        for kind in ["proxy-providers", "rule-providers"] {
            if let Some(providers) = document[kind].as_object_mut() {
                for provider in providers.values_mut() {
                    if !provider["header"].is_object() {
                        provider["header"] = json!({});
                    }
                    if !provider["header"]
                        .as_object()
                        .unwrap()
                        .keys()
                        .any(|key| key.eq_ignore_ascii_case("user-agent"))
                    {
                        provider["header"]["User-Agent"] = json!([ua]);
                    }
                }
            }
        }
    }
}

pub(crate) fn validate_offline_resources(document: &Value) -> protocol::Result<()> {
    let unsupported = |path| {
        MethodError::new(
            "unsupported_config",
            "Offline activation cannot validate this resource",
        )
        .details(json!({"path":path}))
    };
    if document["interface-name"]
        .as_str()
        .is_some_and(|name| !name.is_empty())
    {
        return Err(unsupported("interface-name"));
    }
    // Even built-in SIP003 adapters may read user-supplied PEM paths during parsing.
    if document["proxies"]
        .as_array()
        .is_some_and(|proxies| proxies.iter().any(|proxy| !proxy["plugin"].is_null()))
    {
        return Err(unsupported("proxies.plugin"));
    }
    let external_providers = document["proxy-providers"]
        .as_object()
        .is_some_and(|providers| !providers.is_empty())
        || document["rule-providers"]
            .as_object()
            .is_some_and(|providers| {
                providers
                    .values()
                    .any(|provider| provider["type"] != "inline")
            });
    let geodata_paths = ["mmdb-path", "asn-path", "geosite-path"]
        .iter()
        .any(|key| !document["geodata"][*key].is_null());
    if external_providers || geodata_paths {
        return Err(unsupported("resources"));
    }
    Ok(())
}

pub(crate) fn validate_rewrite_activation(document: &Value) -> protocol::Result<()> {
    let raw = meow_config::parse_raw_yaml(
        &serde_saphyr::to_string(document).map_err(anyhow::Error::from)?,
    )?;
    if let Some(mode) = &raw.mode {
        mode.parse::<meow_common::TunnelMode>().map_err(|error| {
            MethodError::new("invalid_arguments", error).details(json!({"path":"mode"}))
        })?;
    }
    meow_config::validate_named_listeners(&raw)?;
    crate::engine::listener_auth(&raw)?;
    if let Some(address) = raw
        .external_controller
        .as_deref()
        .filter(|address| !address.is_empty())
    {
        crate::engine::controller_loopback(address)?;
        if raw.secret.as_deref().is_none_or(str::is_empty) {
            return Err(MethodError::new(
                "invalid_arguments",
                "External controller requires a secret",
            )
            .details(json!({"path":"secret"})));
        }
    }
    if let Some(address) = raw
        .dns
        .as_ref()
        .and_then(|dns| dns.listen.as_deref())
        .filter(|address| !address.is_empty())
    {
        address
            .parse::<std::net::SocketAddr>()
            .map_err(anyhow::Error::from)?;
    }
    Ok(())
}

pub fn skip_certificates(document: &mut Value) {
    if let Some(proxies) = document["proxies"].as_array_mut() {
        for proxy in proxies {
            if proxy.is_object() {
                proxy["skip-cert-verify"] = json!(true);
            }
        }
    }
}

pub fn route_fingerprint(engine: &Engine) -> String {
    let mut state = Vec::new();
    for (name, proxy) in engine.state.tunnel.route_snapshot().proxies.iter() {
        state.push(format!(
            "{name}|{}|{}|{:?}",
            proxy.adapter_type(),
            proxy.addr(),
            proxy.current()
        ));
    }
    for provider in engine.state.proxy_providers.iter() {
        for proxy in provider.proxies() {
            state.push(format!(
                "p:{}|{}|{}|{}",
                provider.name,
                proxy.name(),
                proxy.adapter_type(),
                proxy.addr()
            ));
        }
    }
    for (name, provider) in engine.state.rule_providers.read().iter() {
        state.push(format!(
            "r:{name}|{:p}|{}",
            std::sync::Arc::as_ptr(&provider.snapshot()),
            provider.rule_count()
        ));
    }
    state.sort_unstable();
    hex::encode(Sha256::digest(state.join("\0").as_bytes()))
}

pub fn provider_fingerprints(engine: &Engine) -> HashMap<String, String> {
    let mut result = HashMap::new();
    for provider in engine.state.proxy_providers.iter() {
        let mut entries = provider
            .proxies()
            .iter()
            .map(|proxy| format!("{}|{}|{}", proxy.name(), proxy.adapter_type(), proxy.addr()))
            .collect::<Vec<_>>();
        entries.sort_unstable();
        result.insert(
            provider.name.clone(),
            format!(
                "{}:{}",
                provider.updated_at_secs(),
                hex::encode(Sha256::digest(entries.join("\0").as_bytes()))
            ),
        );
    }
    for (name, provider) in engine.state.rule_providers.read().iter() {
        result.insert(
            name.clone(),
            format!(
                "{}:{:p}",
                provider.updated_at_secs(),
                std::sync::Arc::as_ptr(&provider.snapshot())
            ),
        );
    }
    result
}

pub async fn memory_stats() -> Value {
    tokio::task::spawn_blocking(|| {
        let mut system = sysinfo::System::new();
        let pid = sysinfo::get_current_pid().ok();
        if let Some(pid) = pid {
            system.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
        }
        let rss = pid
            .and_then(|pid| system.process(pid))
            .map_or(0, |process| process.memory());
        json!({"rss":rss,"heapInuse":0,"heapIdle":0,"stackInuse":0,"runtimeOther":0})
    })
    .await
    .unwrap_or_else(|_| json!({"rss":0,"heapInuse":0,"heapIdle":0,"stackInuse":0,"runtimeOther":0}))
}

pub fn trim_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}

pub fn decrypt(arguments: &Value) -> protocol::Result<String> {
    let bytes = profile::read_bytes(Path::new(protocol::field(arguments, "path")?))?;
    let plain = profile::decrypt_bytes(&bytes, protocol::field(arguments, "age-secret-key")?)?;
    String::from_utf8(plain).map_err(|error| MethodError::new("core_error", error))
}

pub(crate) fn proxy_definition(
    core: &Core,
    document: &Value,
    name: &str,
) -> protocol::Result<Value> {
    if let Some(proxy) = document["proxies"].as_array().and_then(|proxies| {
        proxies
            .iter()
            .find(|proxy| proxy["name"].as_str() == Some(name))
    }) {
        return Ok(proxy.clone());
    }
    let engine = core.active()?;
    for provider in engine.state.proxy_providers.iter() {
        if !provider.proxies().iter().any(|proxy| proxy.name() == name) {
            continue;
        }
        let mapping = &document["proxy-providers"][&provider.name];
        let overrides = &mapping["override"];
        let prefix = overrides["additional-prefix"].as_str().unwrap_or("");
        let Some(original_name) = name.strip_prefix(prefix) else {
            continue;
        };
        let path = active_provider_path(core, document, "proxy-providers", &provider.name)?;
        let source = CandidateProvider {
            section: "proxy-providers",
            name: &provider.name,
            mapping,
            path,
        };
        let bytes = source.read_payload(&source.path)?;
        let payload = parse_proxy_provider(mapping, &bytes)?;
        if let Some(proxy) = payload["proxies"].as_array().and_then(|proxies| {
            proxies
                .iter()
                .find(|proxy| proxy["name"].as_str() == Some(original_name))
        }) {
            let mut proxy = proxy.clone();
            proxy["name"] = json!(name);
            if let Some(dialer) = mapping.get("dialer-proxy").filter(|value| !value.is_null()) {
                proxy["dialer-proxy"] = dialer.clone();
            }
            if let Some(overrides) = overrides.as_object() {
                for (key, value) in overrides {
                    if key != "additional-prefix" && !value.is_null() {
                        proxy[key] = value.clone();
                    }
                }
            }
            return Ok(proxy);
        }
    }
    Ok(Value::Null)
}

pub fn provider_path(core: &Core, mapping: &Value, name: &str) -> protocol::Result<PathBuf> {
    let home = core.home.read().clone();
    let fallback = format!("provider_{name}.yaml");
    let path = PathBuf::from(mapping["path"].as_str().unwrap_or(&fallback));
    let path = if path.is_absolute() {
        path
    } else {
        home.join(path)
    };
    contained(&home, &path)?;
    Ok(path)
}

fn active_provider_path(
    core: &Core,
    document: &Value,
    section: &str,
    name: &str,
) -> protocol::Result<PathBuf> {
    if let Some(path) = document[REWRITE_PROVIDER_FILES][section].get(name) {
        return provider_path(core, &json!({"path":path}), name);
    }
    provider_path(core, &document[section][name], name)
}

fn contained(root: &Path, path: &Path) -> protocol::Result<()> {
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::CurDir => {}
            other => resolved.push(other.as_os_str()),
        }
    }
    if !resolved.starts_with(root) {
        return Err(MethodError::new(
            "invalid_arguments",
            "Path is outside Core home",
        ));
    }
    let mut existing = resolved.as_path();
    while !existing.exists() {
        existing = existing
            .parent()
            .ok_or_else(|| MethodError::new("invalid_arguments", "Invalid provider path"))?;
    }
    let root = root.canonicalize().map_err(anyhow::Error::from)?;
    if !existing
        .canonicalize()
        .map_err(anyhow::Error::from)?
        .starts_with(root)
    {
        return Err(MethodError::new(
            "invalid_arguments",
            "Provider path escapes Core home through a link",
        ));
    }
    Ok(())
}

fn provider_error(code: &str, name: &str, error: impl ToString) -> MethodError {
    MethodError::new(code, error).details(json!({"providerName":name}))
}

fn update_error(name: &str, error: impl ToString) -> MethodError {
    let message = error.to_string();
    let lower = message.to_ascii_lowercase();
    let reason = if lower.contains("tls") || lower.contains("certificate") {
        "tls"
    } else if lower.contains("dns") || lower.contains("resolve") {
        "dns"
    } else if lower.contains("timeout") || lower.contains("timed out") {
        "timeout"
    } else if lower.contains("connect") || lower.contains("eof") {
        "connection"
    } else {
        ""
    };
    let mut result = provider_error(
        if reason.is_empty() {
            "provider_update_error"
        } else {
            "request_error"
        },
        name,
        message.clone(),
    );
    if !reason.is_empty() {
        result.details["reason"] = json!(reason);
    }
    if let Ok(pattern) = regex::Regex::new(r"(?:HTTP[/0-9.]*\s+|status[: ]+)([1-5][0-9]{2})") {
        if let Some(status) = pattern
            .captures(&message)
            .and_then(|cap| cap[1].parse::<u16>().ok())
        {
            result.code = "request_bad_response".into();
            result.details["statusCode"] = json!(status);
        }
    }
    result
}

pub(crate) async fn provider_records(
    core: &Core,
    document: &Value,
    name: Option<&str>,
) -> protocol::Result<Value> {
    let engine = core.active()?;
    let proxies = engine.api("GET", "/providers/proxies", Value::Null).await?;
    let rules = engine.api("GET", "/providers/rules", Value::Null).await?;
    let mut list = Vec::new();
    for (kind, data, section) in [
        ("Proxy", proxies, "proxy-providers"),
        ("Rule", rules, "rule-providers"),
    ] {
        if let Some(providers) = data["providers"].as_object() {
            for (name, provider) in providers {
                let vehicle = match document[section][name]["type"].as_str() {
                    Some("http") => "HTTP",
                    Some("file") => "File",
                    _ => continue,
                };
                let count = provider["proxies"]
                    .as_array()
                    .map(Vec::len)
                    .or_else(|| provider["ruleCount"].as_u64().map(|v| v as usize))
                    .unwrap_or(0);
                list.push(json!({
                    "name": name,
                    "type": kind,
                    "vehicle-type": vehicle,
                    "count": count,
                    "path": active_provider_path(core, document, section, name)?,
                    "update-at": provider["updatedAt"].as_str().unwrap_or("0001-01-01T00:00:00Z"),
                    "subscription-info": provider["subscriptionInfo"],
                }));
            }
        }
    }
    list.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(match name {
        Some(name) => list
            .into_iter()
            .find(|provider| provider["name"] == name)
            .unwrap_or(Value::Null),
        None => json!(list),
    })
}

pub(crate) async fn update_provider(
    core: &Core,
    state: &mut State,
    name: &str,
    upload: Option<&str>,
) -> protocol::Result<Value> {
    let engine = core.active()?;
    let document = &state.document;
    let rule = document["rule-providers"].get(name).is_some();
    let section = if rule {
        "rule-providers"
    } else {
        "proxy-providers"
    };
    let mapping = &document[section][name];
    if !matches!(mapping["type"].as_str(), Some("file" | "http")) {
        return Err(provider_error(
            "provider_not_found",
            name,
            "external provider does not exist",
        ));
    }
    if document.get(REWRITE_PROVIDER_FILES).is_some() && mapping["type"] == "file" {
        return Err(annotate_provider(
            MethodError::new(
                "unsupported_config",
                "Apply a new revision to change a managed file provider",
            ),
            section,
            name,
        ));
    }
    if let Some(text) = upload {
        let source = CandidateProvider {
            section,
            name,
            mapping,
            path: active_provider_path(core, document, section, name)?,
        };
        source
            .check_payload_size(text.len() as u64)
            .map_err(|error| source.error(error))?;
        validate_provider_payload(mapping, text.as_bytes(), rule)
            .map_err(|error| source.error(error))?;
        let path = source.path.as_path();
        let old = match source.read_payload(path) {
            Ok(bytes) => Some(profile::StagedFile::bytes(path, &bytes)?),
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == ErrorKind::NotFound) =>
            {
                None
            }
            Err(error) => return Err(source.error(error)),
        };
        profile::StagedFile::bytes(path, text.as_bytes())?.commit()?;
        let path = source.path;
        if let Err(error) = core.reload_provider_locked(state, name, rule).await {
            let restore = match old {
                Some(old) => old.commit(),
                None => std::fs::remove_file(&path).map_err(anyhow::Error::from),
            };
            if let Err(restore) = restore {
                core.invalidate_engine(state).await;
                return Err(provider_error(
                    "provider_rollback_failed",
                    name,
                    format!("{error}; restore provider cache: {restore}"),
                ));
            }
            if let Err(rollback) = core.reload_current_locked(state).await {
                return Err(provider_error(
                    "provider_rollback_failed",
                    name,
                    format!("{error}; rollback: {rollback}"),
                ));
            }
            return Err(provider_error("provider_update_error", name, error));
        }
    } else {
        if rule {
            let provider = engine
                .state
                .rule_providers
                .read()
                .get(name)
                .cloned()
                .ok_or_else(|| {
                    provider_error("provider_not_found", name, "rule provider does not exist")
                })?;
            provider
                .refresh()
                .await
                .map_err(|e| update_error(name, e))?;
        } else {
            let provider = engine
                .state
                .proxy_providers
                .get(name)
                .map(|entry| entry.value().clone())
                .ok_or_else(|| {
                    provider_error("provider_not_found", name, "proxy provider does not exist")
                })?;
            provider
                .refresh()
                .await
                .map_err(|e| update_error(name, e))?;
        }
    }
    core.route_changed(false);
    crate::ownership::schedule(&core.home.read());
    Ok(json!(""))
}

fn parse_proxy_provider(mapping: &Value, bytes: &[u8]) -> Result<Value> {
    if !flclash_profile_codec::is_age_payload(bytes) {
        return profile::parse(std::str::from_utf8(bytes)?);
    }
    let identity = mapping["age-secret-key"]
        .as_str()
        .context("Proxy provider requires an age identity")?;
    let decoded = profile::decrypt_bytes(bytes, identity)
        .map_err(|_| anyhow::anyhow!("Proxy provider age decryption failed"))?;
    let payload = std::str::from_utf8(&decoded)
        .ok()
        .and_then(|text| profile::parse(text).ok())
        .context("Decrypted proxy provider contains an invalid payload")?;
    Ok(payload)
}

pub fn validate_provider_payload(mapping: &Value, bytes: &[u8], rule: bool) -> Result<()> {
    if rule {
        let behavior = match mapping["behavior"].as_str() {
            Some("domain") => meow_rules::RuleSetBehavior::Domain,
            Some("ipcidr") => meow_rules::RuleSetBehavior::IpCidr,
            Some("classical") => meow_rules::RuleSetBehavior::Classical,
            _ => bail!("Unknown rule provider behavior"),
        };
        if meow_rules::is_mrs_bytes(bytes) {
            meow_rules::build_rule_set_from_mrs_with_behavior(
                bytes,
                &ParserContext::empty(),
                Some(behavior),
                true,
            )
            .map_err(anyhow::Error::msg)?;
        } else {
            let text = std::str::from_utf8(bytes)?;
            let (format, entries) = rule_entries(text)?;
            let _ = format;
            if behavior == meow_rules::RuleSetBehavior::Domain
                && entries.iter().any(|entry| entry.contains('/'))
            {
                bail!("Domain rule provider entries cannot contain a slash");
            }
            meow_rules::build_rule_set_checked(behavior, &entries, &ParserContext::empty())
                .map_err(anyhow::Error::msg)?;
        }
    } else {
        let payload = parse_proxy_provider(mapping, bytes)?;
        for proxy in payload["proxies"]
            .as_array()
            .context("Provider payload has no proxies list")?
        {
            let error = validate_proxy_message(proxy);
            if !error.is_empty() {
                if flclash_profile_codec::is_age_payload(bytes) {
                    bail!("Decrypted proxy provider contains an invalid node");
                }
                bail!("{}: {error}", proxy["name"]);
            }
        }
    }
    Ok(())
}

pub(crate) fn isolate_rewrite_providers(document: &mut Value) -> protocol::Result<()> {
    provider_user_agent(document);
    let routes = json!([document["proxies"], document["proxy-groups"]]);
    for section in ["proxy-providers", "rule-providers"] {
        let Some(providers) = document.get_mut(section).and_then(Value::as_object_mut) else {
            continue;
        };
        for (name, mapping) in providers {
            if mapping["type"] == "http" {
                let egress = match mapping["proxy"].as_str() {
                    Some("DIRECT") => &Value::Null,
                    None | Some("") if section == "proxy-providers" => &Value::Null,
                    _ => &routes,
                };
                let identity = serde_json::to_vec(&(section, name, &*mapping, egress))
                    .map_err(anyhow::Error::from)?;
                let hash = hex::encode(Sha256::digest(identity));
                mapping["path"] = json!(format!("providers/rewrite/{hash}.yaml"));
            }
        }
    }
    Ok(())
}

fn annotate_provider(mut error: MethodError, section: &str, name: &str) -> MethodError {
    if !error.details.is_object() {
        error.details = json!({});
    }
    error.details["path"] = json!(format!("{section}.{name}"));
    error.details["providerName"] = json!(name);
    if let Some((id, _)) = name
        .strip_prefix("flclash-")
        .and_then(|name| name.split_once('-'))
    {
        error.details["profileId"] = json!(id);
    }
    error
}

pub async fn preflight_providers(core: &Core, document: &Value) -> protocol::Result<()> {
    for (section, rule) in [("proxy-providers", false), ("rule-providers", true)] {
        let Some(providers) = document[section].as_object() else {
            continue;
        };
        for (name, mapping) in providers {
            if mapping["type"] == "inline" && rule {
                continue;
            }
            let path = provider_path(core, mapping, name)?;
            let path_for_read = path.clone();
            let read_res = tokio::task::spawn_blocking(move || std::fs::read(&path_for_read))
                .await
                .map_err(anyhow::Error::from)?;
            let bytes = match read_res {
                Ok(bytes) => bytes,
                Err(error) if mapping["type"] == "file" => {
                    return Err(provider_error("provider_update_error", name, error));
                }
                Err(_) => {
                    let url = protocol::field(mapping, "url")?;
                    let bytes = download(core, url, mapping["proxy"].as_str()).await?;
                    validate_provider_payload(mapping, &bytes, rule)
                        .map_err(|error| provider_error("provider_update_error", name, error))?;
                    let path_for_write = path;
                    tokio::task::spawn_blocking(move || {
                        profile::StagedFile::bytes(&path_for_write, &bytes)?.commit()
                    })
                    .await
                    .map_err(anyhow::Error::from)??;
                    continue;
                }
            };
            validate_provider_payload(mapping, &bytes, rule)
                .map_err(|error| provider_error("provider_update_error", name, error))?;
        }
    }
    Ok(())
}

pub(crate) const REWRITE_PROVIDER_FILES: &str = "x-flclash-provider-files";
pub(crate) const REQUIRE_PROVIDER_PAYLOADS: &str = "x-flclash-require-provider-payloads";
const PROVIDER_SECTIONS: [&str; 2] = ["proxy-providers", "rule-providers"];
// The pinned meow-config transport's MAX_BODY_BYTES is private.
const MAX_HTTP_PROVIDER_CACHE_BYTES: u64 = 256 * 1024 * 1024;

pub(crate) fn bind_rewrite_provider_files(document: &mut Value) {
    if let Some(files) = document
        .as_object_mut()
        .and_then(|map| map.shift_remove(REWRITE_PROVIDER_FILES))
    {
        for section in PROVIDER_SECTIONS {
            if let Some(paths) = files[section].as_object() {
                for (name, path) in paths {
                    if let Some(provider) = document
                        .get_mut(section)
                        .and_then(|section| section.get_mut(name))
                    {
                        provider["path"] = path.clone();
                    }
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct ProviderStage {
    created: Vec<PathBuf>,
    owned: PathsByProvider,
    used: PathsByProvider,
}

impl ProviderStage {
    fn protects(&mut self, home: &Path, section: &str, name: &str, path: &Path) {
        let used = self
            .used
            .entry(provider_cache::provider_id(section, name))
            .or_default();
        used.extend(provider_cache::cache_name(home, path));
        if let Ok(actual) = path.canonicalize() {
            if let Ok(home) = home.canonicalize() {
                used.extend(provider_cache::cache_name(&home, &actual));
            }
        }
    }

    fn materialize(
        &mut self,
        provider: &CandidateProvider<'_>,
        target: PathBuf,
        bytes: &[u8],
    ) -> Result<()> {
        provider.check_payload_size(bytes.len() as u64)?;
        if !target.exists() && profile::StagedFile::bytes(&target, bytes)?.commit_new()? {
            self.created.push(target);
        } else if !provider.payload_matches(&target, bytes)? {
            bail!("Provider cache changed while preparing the candidate");
        }
        Ok(())
    }

    fn materialize_owned(
        &mut self,
        home: &Path,
        provider: &CandidateProvider<'_>,
        target: PathBuf,
        bytes: &[u8],
    ) -> Result<()> {
        self.protects(home, provider.section, provider.name, &target);
        let before = self.created.len();
        let filename = provider_cache::cache_name(home, &target);
        self.materialize(provider, target, bytes)?;
        if self.created.len() > before {
            self.owned
                .entry(provider_cache::provider_id(provider.section, provider.name))
                .or_default()
                .extend(filename);
        }
        Ok(())
    }

    pub(crate) fn keep(mut self, cache: Option<&mut ProviderCache>) {
        self.created.clear();
        if let Some(cache) = cache {
            cache.settle(&self.used, std::mem::take(&mut self.owned));
        }
    }
}

impl Drop for ProviderStage {
    fn drop(&mut self) {
        for path in &self.created {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct CandidateProvider<'a> {
    section: &'static str,
    name: &'a str,
    mapping: &'a Value,
    path: PathBuf,
}

impl CandidateProvider<'_> {
    fn error(&self, error: impl ToString) -> MethodError {
        annotate_provider(
            provider_error("provider_update_error", self.name, error),
            self.section,
            self.name,
        )
    }

    fn is_rule(&self) -> bool {
        self.section == "rule-providers"
    }

    fn is_http(&self) -> bool {
        self.mapping["type"] == "http"
    }

    fn rebind_http_cache(
        &mut self,
        core: &Core,
        files: &mut Value,
        identity: impl serde::Serialize,
    ) -> protocol::Result<()> {
        let bytes = serde_json::to_vec(&identity).map_err(anyhow::Error::from)?;
        let hash = hex::encode(Sha256::digest(bytes));
        let path = json!(format!("providers/rewrite/{hash}.yaml"));
        self.path = provider_path(core, &json!({"path":path}), self.name)
            .map_err(|error| annotate_provider(error, self.section, self.name))?;
        files[self.section][self.name] = path;
        Ok(())
    }

    fn repair_http_cache(
        &mut self,
        core: &Core,
        files: &mut Value,
        malformed: &[u8],
    ) -> protocol::Result<()> {
        let name = self
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned());
        let digest = hex::encode(Sha256::digest(malformed));
        self.rebind_http_cache(core, files, ("invalid-cache", name, digest))
    }

    fn download_route<'a>(&'a self, raw: &'a raw::RawConfig) -> Option<&'a str> {
        self.mapping["proxy"]
            .as_str()
            .filter(|name| !name.is_empty())
            .or_else(|| {
                if self.is_rule() {
                    raw.proxies.as_deref()?.first()?["name"].as_str()
                } else {
                    None
                }
            })
            .map(str::trim)
            .filter(|name| !name.eq_ignore_ascii_case("DIRECT"))
    }

    fn read_payload(&self, path: &Path) -> Result<Vec<u8>> {
        if !self.is_http() {
            return profile::read_bytes(path);
        }
        let (mut file, size) = self.open_payload(path)?;
        let mut bytes = Vec::with_capacity(size as usize);
        file.by_ref()
            .take(MAX_HTTP_PROVIDER_CACHE_BYTES)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 == MAX_HTTP_PROVIDER_CACHE_BYTES
            && read_exact_or_eof(&mut file, &mut [0])?
        {
            self.check_payload_size(MAX_HTTP_PROVIDER_CACHE_BYTES + 1)?;
        }
        Ok(bytes)
    }

    async fn fetch(
        &self,
        routes: &meow_config::CandidateProviderRoutes,
        raw: &raw::RawConfig,
    ) -> protocol::Result<Vec<u8>> {
        let (proxy, headers) = if self.is_rule() {
            let definition = &raw.rule_providers.as_ref().unwrap()[self.name];
            (
                routes.rule_provider_proxy(raw, definition),
                definition.header.as_ref(),
            )
        } else {
            let definition = &raw.proxy_providers.as_ref().unwrap()[self.name];
            (
                routes.download_proxy(definition.proxy.as_deref()),
                definition.header.as_ref(),
            )
        };
        let proxy = proxy.map_err(|error| self.error(error))?;
        let headers = headers.map(raw::flatten_header_map).unwrap_or_default();
        let url = protocol::field(self.mapping, "url")
            .map_err(|error| annotate_provider(error, self.section, self.name))?;
        meow_config::internal_http::fetch(url, proxy.as_ref(), &headers)
            .await
            .map_err(|error| {
                annotate_provider(update_error(self.name, error), self.section, self.name)
            })
    }

    fn payload_matches(&self, path: &Path, bytes: &[u8]) -> Result<bool> {
        let (mut file, size) = self.open_payload(path)?;
        if size != bytes.len() as u64 {
            return Ok(false);
        }
        let mut buffer = [0; 16 * 1024];
        for chunk in bytes.chunks(buffer.len()) {
            let buffer = &mut buffer[..chunk.len()];
            if !read_exact_or_eof(&mut file, buffer)? || buffer != chunk {
                return Ok(false);
            }
        }
        if read_exact_or_eof(&mut file, &mut [0])? {
            self.check_payload_size(size + 1)?;
            return Ok(false);
        }
        Ok(true)
    }

    fn open_payload(&self, path: &Path) -> Result<(File, u64)> {
        let file = File::open(path).with_context(|| format!("Read {}", path.display()))?;
        let size = file.metadata()?.len();
        self.check_payload_size(size)?;
        Ok((file, size))
    }

    fn check_payload_size(&self, size: u64) -> Result<()> {
        let (limit, description) = if self.is_http() {
            (MAX_HTTP_PROVIDER_CACHE_BYTES, "HTTP provider cache")
        } else {
            (profile::MAX_PROFILE_BYTES, "Profile")
        };
        if size > limit {
            bail!("{description} exceeds {} MiB", limit / (1024 * 1024));
        }
        Ok(())
    }
}

fn read_exact_or_eof(file: &mut File, buffer: &mut [u8]) -> Result<bool> {
    match file.read_exact(buffer) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(crate) async fn stage_rewrite_providers(
    core: &Core,
    document: &mut Value,
    mut effective: Value,
) -> protocol::Result<ProviderStage> {
    let home = core.home.read().clone();
    profile::normalize_geodata_paths(&mut effective, &home);
    let providers = PROVIDER_SECTIONS
        .into_iter()
        .flat_map(|section| {
            effective[section]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(move |(name, mapping)| {
                    (mapping["type"] != "inline").then_some((section, name.as_str(), mapping))
                })
        })
        .map(|(section, name, mapping)| {
            if mapping["type"] == "http" && !managed_http_cache(&mapping["path"]) {
                return Err(annotate_provider(
                    MethodError::new(
                        "invalid_arguments",
                        "Expected a compiled provider cache path",
                    ),
                    section,
                    name,
                ));
            }
            let path = provider_path(core, mapping, name)
                .map_err(|error| annotate_provider(error, section, name))?;
            Ok(CandidateProvider {
                section,
                name,
                mapping,
                path,
            })
        })
        .collect::<protocol::Result<Vec<_>>>()?;
    let mut stage = ProviderStage::default();
    for provider in &providers {
        stage.protects(&home, provider.section, provider.name, &provider.path);
    }
    if providers.is_empty() {
        return Ok(stage);
    }
    let raw = meow_config::parse_raw_yaml(
        &serde_saphyr::to_string(&effective).map_err(anyhow::Error::from)?,
    )?;
    let routes = meow_config::CandidateProviderRoutes::build(&raw, &home)?;
    let (mut http_providers, file_providers): (Vec<_>, Vec<_>) =
        providers.into_iter().partition(CandidateProvider::is_http);
    let mut rules = meow_config::rule_provider::PrefetchedPayloads::new();
    let preserve_files = document.get(REWRITE_PROVIDER_FILES).is_some();
    let mut files = document
        .get(REWRITE_PROVIDER_FILES)
        .cloned()
        .unwrap_or_else(|| json!({}));
    for provider in &file_providers {
        let bytes = provider
            .read_payload(&provider.path)
            .map_err(|error| provider.error(error))?;
        seed_candidate_provider(&routes, &mut rules, provider, &bytes).await?;
        if provider.mapping["type"] == "file" && !preserve_files {
            let id = serde_json::to_vec(&(provider.section, provider.name))
                .map_err(anyhow::Error::from)?;
            let mut hash = Sha256::new();
            hash.update(id);
            hash.update(&bytes);
            let relative = format!(
                "providers/rewrite/file-{}.bin",
                hex::encode(hash.finalize())
            );
            let target = provider_path(core, &json!({"path":relative}), provider.name)
                .map_err(|error| annotate_provider(error, provider.section, provider.name))?;
            stage
                .materialize_owned(&home, provider, target, &bytes)
                .map_err(|error| provider.error(error))?;
            files[provider.section][provider.name] = json!(relative);
        }
    }
    let mut pending = Vec::new();
    let mut cached_rules = HashMap::new();
    for (index, provider) in http_providers.iter_mut().enumerate() {
        if let Some(route) = provider.download_route(&raw).filter(|_| !preserve_files) {
            let inputs = download_route_providers(&raw, &routes, route)
                .into_iter()
                .filter_map(|name| {
                    let snapshot = files["proxy-providers"].get(name)?;
                    Some((name, &effective["proxy-providers"][name], snapshot))
                })
                .collect::<Vec<_>>();
            if !inputs.is_empty() {
                let identity =
                    serde_json::to_value(("file-route", &provider.mapping["path"], inputs))
                        .map_err(anyhow::Error::from)?;
                provider.rebind_http_cache(core, &mut files, identity)?;
            }
        }
        let mut cache_hit = false;
        for _ in 0..2 {
            stage.protects(&home, provider.section, provider.name, &provider.path);
            if !provider.path.exists() {
                break;
            }
            let bytes = provider
                .read_payload(&provider.path)
                .map_err(|error| provider.error(error))?;
            if seed_candidate_provider(&routes, &mut rules, provider, &bytes)
                .await
                .is_ok()
            {
                if provider.is_rule() {
                    cached_rules.insert(provider.name, index);
                }
                cache_hit = true;
                break;
            }
            provider.repair_http_cache(core, &mut files, &bytes)?;
        }
        if !cache_hit {
            pending.push(index);
        }
    }
    let mut new_caches = Vec::new();
    while !pending.is_empty() {
        let unloaded: HashSet<_> = pending
            .iter()
            .map(|&index| &http_providers[index])
            .filter(|provider| !provider.is_rule())
            .map(|provider| provider.name)
            .collect();
        let index = pending.iter().position(|&index| {
            let provider = &http_providers[index];
            !provider.download_route(&raw).is_some_and(|name| {
                download_route_providers(&raw, &routes, name)
                    .iter()
                    .any(|name| unloaded.contains(name))
            })
        });
        let Some(index) = index else {
            let blocked = &http_providers[pending[0]];
            return Err(annotate_provider(
                MethodError::new(
                    "unsupported_config",
                    "Cold-start provider routing depends on an unloaded provider",
                ),
                blocked.section,
                blocked.name,
            ));
        };
        let index = pending.remove(index);
        let provider = &http_providers[index];
        let bytes = provider.fetch(&routes, &raw).await?;
        seed_candidate_provider(&routes, &mut rules, provider, &bytes).await?;
        new_caches.push((index, bytes));
    }
    let mut rules = Arc::new(rules);
    while !rules.is_empty() {
        let context = routes
            .rule_provider_context(&raw, Arc::clone(&rules))
            .await?;
        let mut rejected = None;
        let mut repairs = Vec::new();
        for (name, bytes) in rules.iter() {
            let definition = &raw.rule_providers.as_ref().unwrap()[name];
            let Err(error) =
                meow_config::validate_candidate_rule_provider(definition, bytes, &context)
            else {
                continue;
            };
            if let Some(index) = cached_rules.remove(name) {
                repairs.push((index, bytes));
                continue;
            }
            let provider = file_providers
                .iter()
                .chain(http_providers.iter())
                .find(|provider| provider.is_rule() && provider.name == name)
                .unwrap();
            rejected.get_or_insert_with(|| provider.error(error));
        }
        if repairs.is_empty() {
            if let Some(error) = rejected {
                return Err(error);
            }
            break;
        }
        let repaired = repairs
            .into_iter()
            .map(|(index, malformed)| {
                http_providers[index].repair_http_cache(core, &mut files, malformed)?;
                Ok(index)
            })
            .collect::<protocol::Result<Vec<_>>>()?;
        let rules = Arc::get_mut(&mut rules).context("Provider validation retained payloads")?;
        for index in repaired {
            let provider = &http_providers[index];
            stage.protects(&home, provider.section, provider.name, &provider.path);
            let bytes = if provider.path.exists() {
                provider
                    .read_payload(&provider.path)
                    .map_err(|error| provider.error(error))?
            } else {
                let fetched = provider.fetch(&routes, &raw).await?;
                new_caches.push((index, fetched.clone()));
                fetched
            };
            rules.insert(provider.name.to_owned(), bytes);
        }
    }
    for (index, bytes) in new_caches {
        let provider = &http_providers[index];
        stage
            .materialize_owned(&home, provider, provider.path.clone(), &bytes)
            .map_err(|error| provider.error(error))?;
    }
    if files.as_object().is_some_and(|files| !files.is_empty()) {
        document[REWRITE_PROVIDER_FILES] = files;
    }
    Ok(stage)
}

async fn seed_candidate_provider(
    routes: &meow_config::CandidateProviderRoutes,
    rules: &mut meow_config::rule_provider::PrefetchedPayloads,
    provider: &CandidateProvider<'_>,
    bytes: &[u8],
) -> protocol::Result<()> {
    if provider.is_rule() {
        rules.insert(provider.name.to_owned(), bytes.to_vec());
    } else {
        routes
            .seed_proxy_provider(provider.name, bytes)
            .await
            .map_err(|error| provider.error(error))?;
    }
    Ok(())
}

fn managed_http_cache(path: &Value) -> bool {
    path.as_str()
        .and_then(|path| path.strip_prefix("providers/rewrite/"))
        .and_then(|path| path.strip_suffix(".yaml"))
        .is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn download_route_providers<'a>(
    raw: &'a raw::RawConfig,
    routes: &meow_config::CandidateProviderRoutes,
    name: &'a str,
) -> BTreeSet<&'a str> {
    let mut providers = BTreeSet::new();
    let mut visited = HashSet::new();
    let mut names = vec![name];
    let mut parsed = Vec::new();
    while let Some(name) = names.pop() {
        if !visited.insert(name) {
            continue;
        }
        if let Ok(Some(proxy)) = routes.download_proxy(Some(name)) {
            parsed.push(proxy);
        }
        if let Some(group) = raw
            .proxy_groups
            .iter()
            .flatten()
            .find(|group| group.name == name)
        {
            for provider in group.use_providers.iter().flatten().map(String::as_str) {
                if !providers.insert(provider) {
                    continue;
                }
                if let Some(definition) = raw
                    .proxy_providers
                    .as_ref()
                    .and_then(|map| map.get(provider))
                {
                    let front = definition
                        .override_
                        .as_ref()
                        .and_then(|map| map.get("dialer-proxy"))
                        .and_then(Value::as_str)
                        .or(definition.dialer_proxy.as_deref());
                    names.extend(front.map(str::trim));
                }
            }
            names.extend(group.proxies.iter().flatten().map(String::as_str));
            names.extend(group.empty_fallback.as_deref());
        } else if name == "GLOBAL" {
            names.extend(
                raw.proxy_groups
                    .iter()
                    .flatten()
                    .map(|group| group.name.as_str()),
            );
            names.extend(
                raw.proxies
                    .iter()
                    .flatten()
                    .filter_map(|proxy| proxy["name"].as_str()),
            );
        }
        if let Some(proxy) = raw
            .proxies
            .iter()
            .flatten()
            .find(|proxy| proxy["name"] == name)
        {
            names.extend(proxy["dialer-proxy"].as_str().map(str::trim));
        }
    }
    // Parsed node handles carry the effective dialer after filtering and overrides.
    let mut visited = HashSet::new();
    while let Some(proxy) = parsed.pop() {
        if !visited.insert(Arc::as_ptr(&proxy).cast::<()>()) {
            continue;
        }
        let groups = proxy
            .app_route_source_options()
            .into_iter()
            .flat_map(|options| &options.providers);
        let node = proxy
            .app_route_node()
            .and_then(|node| node.provider.as_ref());
        for provider in groups.chain(node) {
            if let Some((name, _)) = raw
                .proxy_providers
                .as_ref()
                .and_then(|providers| providers.get_key_value(provider.as_str()))
            {
                providers.insert(name.as_str());
            }
        }
        if let Some((_, Some(dialer))) = proxy.app_route_dialer() {
            parsed.push(dialer);
        }
        parsed.extend(proxy.member_proxies().into_iter().flatten());
    }
    providers
}

pub async fn clear_effect(core: &Core, arguments: &Value) -> protocol::Result<()> {
    let id = arguments
        .as_i64()
        .filter(|id| *id > 0)
        .ok_or_else(|| MethodError::new("invalid_arguments", "invalid profile id"))?;
    let home = core.home.read().clone();
    if home.as_os_str().is_empty() {
        return Err(MethodError::new("not_initialized", "not initialized"));
    }
    let target = home.join("profiles").join("providers").join(id.to_string());
    contained(&home, &target)?;
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        if target.exists() {
            std::fs::remove_dir_all(&target)?;
        }
        Ok(())
    })
    .await
    .map_err(anyhow::Error::from)??;
    Ok(())
}

pub fn rule_entries(text: &str) -> Result<(&'static str, Vec<String>)> {
    if let Ok(value) = profile::parse(text) {
        if value.get("payload").is_some() || value.get("rules").is_some() {
            let mut entries = Vec::new();
            for key in ["payload", "rules"] {
                for entry in profile::array(&value, key)? {
                    let entry = entry
                        .as_str()
                        .context("Rule set entries must be strings")?
                        .trim();
                    if !entry.is_empty() {
                        entries.push(entry.to_owned());
                    }
                }
            }
            return Ok(("yaml", entries));
        }
    }
    Ok((
        "text",
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
            .map(str::to_owned)
            .collect(),
    ))
}

fn cidr(value: &str) -> Option<String> {
    value
        .parse::<ipnet::IpNet>()
        .map(|net| net.to_string())
        .ok()
        .or_else(|| {
            value
                .parse::<std::net::IpAddr>()
                .ok()
                .map(|ip| format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }))
        })
}

pub fn compile_rule_set(
    bytes: &[u8],
    allow_empty: bool,
) -> protocol::Result<(Value, Option<Vec<u8>>)> {
    if meow_rules::is_mrs_bytes(bytes) {
        let (behavior, _) = dump_mrs(bytes)?;
        return Ok((json!({"behavior":behavior,"format":"mrs"}), None));
    }
    let (format, entries) = rule_entries(
        std::str::from_utf8(bytes).map_err(|e| MethodError::new("rule_set_invalid", e))?,
    )?;
    if entries.is_empty() {
        if allow_empty {
            return Ok((json!({"behavior":"classical","format":format}), None));
        }
        return Err(MethodError::new(
            "rule_set_empty",
            "rule set has no usable entries",
        ));
    }
    let mut keys = Vec::new();
    let mut domains = 0;
    let mut cidrs = 0;
    let mut classical = false;
    for entry in &entries {
        if entry.contains(',') {
            let parts = entry.split(',').map(str::trim).collect::<Vec<_>>();
            if parts.len() != 2 {
                classical = true;
                break;
            }
            match parts[0].to_ascii_uppercase().as_str() {
                "DOMAIN"
                    if !parts[1].is_empty()
                        && !parts[1].contains(['+', '*', '/'])
                        && !parts[1].starts_with('.') =>
                {
                    domains += 1;
                    keys.push(parts[1].to_owned());
                }
                "DOMAIN-SUFFIX"
                    if !parts[1].is_empty()
                        && !parts[1].contains(['+', '*', '/'])
                        && !parts[1].starts_with('.') =>
                {
                    domains += 1;
                    keys.push(format!("+.{}", parts[1]));
                }
                "IP-CIDR" | "IP-CIDR6" => {
                    if let Some(cidr) = cidr(parts[1]) {
                        cidrs += 1;
                        keys.push(cidr);
                    } else {
                        classical = true;
                        break;
                    }
                }
                _ => {
                    classical = true;
                    break;
                }
            }
        } else if let Some(cidr) = cidr(entry) {
            cidrs += 1;
            keys.push(cidr);
        } else {
            domains += 1;
            keys.push(entry.clone());
        }
    }
    if domains > 0 && cidrs > 0 && !entries.iter().any(|entry| entry.contains(',')) {
        return Err(MethodError::new(
            "rule_set_mixed",
            "rule set mixes domains and IP ranges",
        ));
    }
    if classical || domains > 0 && cidrs > 0 {
        return Ok((json!({"behavior":"classical","format":format}), None));
    }
    let behavior = if cidrs > 0 { "ipcidr" } else { "domain" };
    if behavior == "domain" && keys.iter().any(|entry| entry.contains('/')) {
        return Err(MethodError::new(
            "rule_set_invalid",
            "Domain rule entries cannot contain a slash",
        ));
    }
    let mrs = encode_mrs(behavior, &keys)?;
    meow_rules::build_rule_set_from_mrs(&mrs, &ParserContext::empty())
        .map_err(|e| MethodError::new("rule_set_invalid", e))?;
    Ok((json!({"behavior":behavior,"format":format}), Some(mrs)))
}

fn encode_mrs(behavior: &str, entries: &[String]) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    for entry in entries {
        if behavior == "ipcidr" {
            match entry.parse::<ipnet::IpNet>()? {
                ipnet::IpNet::V4(net) => {
                    payload.push(4);
                    payload.extend(net.addr().octets());
                    payload.push(net.prefix_len());
                }
                ipnet::IpNet::V6(net) => {
                    payload.push(16);
                    payload.extend(net.addr().octets());
                    payload.push(net.prefix_len());
                }
            }
        } else {
            payload.extend(
                u16::try_from(entry.len())
                    .context("Domain rule exceeds MRS length limit")?
                    .to_be_bytes(),
            );
            payload.extend(entry.as_bytes());
        }
    }
    let mut result = b"MRS!".to_vec();
    result.push(1);
    result.push(if behavior == "ipcidr" { 1 } else { 0 });
    result.extend(u32::try_from(entries.len())?.to_be_bytes());
    result.extend(zstd::encode_all(Cursor::new(payload), 3)?);
    Ok(result)
}

pub fn dump_mrs(bytes: &[u8]) -> protocol::Result<(&'static str, Vec<String>)> {
    let result = (|| -> Result<_> {
        if bytes.starts_with(&mrs_parser::ZSTD_MAGIC) {
            let payload = mrs_parser::parse_upstream_ruleset_mrs(bytes)?;
            return Ok((
                if payload.behavior == 1 {
                    "ipcidr"
                } else {
                    "domain"
                },
                payload.entries,
            ));
        }
        let (header, compressed) = mrs_parser::parse_header(bytes)?;
        let payload = mrs_parser::decompress_payload(compressed)?;
        let mut entries = Vec::new();
        let behavior = match header.type_tag {
            0 => {
                mrs_parser::stream_string_list(Cursor::new(payload), |entry| {
                    entries.push(entry.to_owned())
                })?;
                "domain"
            }
            1 => {
                mrs_parser::stream_ipcidr_list(Cursor::new(payload), |net| {
                    entries.push(net.to_string())
                })?;
                "ipcidr"
            }
            _ => bail!("Unsupported MRS behavior"),
        };
        Ok((behavior, entries))
    })();
    result.map_err(|e| MethodError::new("rule_set_invalid", e))
}

pub async fn rule_set(core: &Core, method: &str, arguments: &Value) -> protocol::Result<Value> {
    if method == "dumpRuleSet" {
        return Ok(json!(dump_mrs(&profile::read_bytes(Path::new(
            protocol::string(arguments)?
        ))?)?
        .1
        .join("\n")));
    }
    let name = protocol::field(arguments, "name")?;
    if name.is_empty()
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
    {
        return Err(MethodError::new(
            "invalid_arguments",
            "invalid rule set name",
        ));
    }
    let home = core.home.read().clone();
    if home.as_os_str().is_empty() {
        return Err(MethodError::new("not_initialized", "not initialized"));
    }
    let source = home.join("providers").join("rules").join(name);
    contained(&home, &source)?;
    let url = arguments["url"].as_str().unwrap_or("");
    let bytes = if url.is_empty() {
        profile::read_bytes(&source)?
    } else {
        download(core, url, None).await?
    };
    let (info, mrs) = compile_rule_set(&bytes, url.is_empty())?;
    if !url.is_empty() {
        profile::StagedFile::bytes(&source, &bytes)?.commit()?;
    }
    if let Some(mrs) = mrs {
        profile::StagedFile::bytes(&PathBuf::from(format!("{}.mrs", source.display())), &mrs)?
            .commit()?;
    }
    crate::ownership::schedule(&home);
    Ok(info)
}

pub async fn download(core: &Core, url: &str, name: Option<&str>) -> protocol::Result<Vec<u8>> {
    let engine = core.active().ok();
    let proxy = match (name, engine.as_ref()) {
        (Some(name), Some(engine)) if !name.is_empty() && name != "DIRECT" => {
            Some(engine.proxy(name)?)
        }
        (Some(name), None) if !name.is_empty() && name != "DIRECT" => {
            return Err(MethodError::new(
                "not_initialized",
                "Download proxy is not available",
            ));
        }
        _ => None,
    };
    meow_config::internal_http::fetch(url, proxy.as_ref(), &[])
        .await
        .map_err(|e| update_error("", e))
}

pub async fn geo(core: &Core, arguments: &Value) -> protocol::Result<Value> {
    let kind = protocol::string(arguments)?;
    if !matches!(kind, "MMDB" | "ASN" | "GEOIP" | "GEOSITE") {
        return Err(MethodError::new(
            "invalid_arguments",
            format!("unknown geo resource: {kind}"),
        ));
    }
    if kind == "GEOIP" {
        return Err(MethodError::new(
            "unsupported_geo",
            "meow-rs uses the configured GeoIP MMDB and cannot consume geoip.dat; update MMDB instead",
        ));
    }
    let _claim = UpdateClaim::new(core, format!("geo:{kind}")).ok_or_else(|| {
        MethodError::new(
            "core_error",
            format!("geo update already in progress: {kind}"),
        )
    })?;
    core.events
        .push("geoUpdate", json!({"type":kind,"updating":true}));
    let result = async {
        let mut document = core.document().await;
        let home = core.home.read().clone();
        profile::normalize_geodata_paths(&mut document, &home);
        let raw = meow_config::parse_raw_yaml(
            &serde_saphyr::to_string(&document).map_err(anyhow::Error::from)?,
        )?;
        let config = meow_config::geodata::parse_geodata(&raw)?;
        let (url, path) = match kind {
            "MMDB" => (
                config.mmdb_url,
                config
                    .mmdb_path
                    .unwrap_or_else(|| home.join("Country.mmdb")),
            ),
            "ASN" => (
                config.asn_url,
                config.asn_path.unwrap_or_else(|| home.join("ASN.mmdb")),
            ),
            _ => (
                config.geosite_url,
                config
                    .geosite_path
                    .unwrap_or_else(|| home.join("geosite.dat")),
            ),
        };
        let path = if path.is_absolute() {
            path
        } else {
            home.join(path)
        };
        contained(&home, &path)?;
        let bytes = download(core, &url, config.proxy.as_deref()).await?;
        if kind == "GEOSITE" {
            meow_rules::geosite::GeositeDB::from_bytes(&bytes, None)
                .map_err(anyhow::Error::from)?;
        } else {
            maxminddb::Reader::from_source(bytes.clone()).map_err(anyhow::Error::from)?;
        }
        let path_for_read = path.clone();
        let old = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<Vec<u8>>> {
            let old = match std::fs::read(&path_for_read) {
                Ok(existing) => Some(existing),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            profile::StagedFile::bytes(&path_for_read, &bytes)?.commit()?;
            Ok(old)
        })
        .await
        .map_err(anyhow::Error::from)??;
        if let Err(error) = core.rebuild_current().await {
            let path_for_restore = path;
            let restore = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                match old {
                    Some(old) => profile::StagedFile::bytes(&path_for_restore, &old)?.commit(),
                    None => std::fs::remove_file(&path_for_restore).map_err(anyhow::Error::from),
                }
            })
            .await
            .map_err(anyhow::Error::from)
            .and_then(|res| res);
            if let Err(restore) = restore {
                core.invalidate_current_engine().await;
                return Err(MethodError::new(
                    "geodata_rollback_failed",
                    format!("{}; restore geodata: {restore:#}", error.message),
                ));
            }
            return Err(error);
        }
        crate::ownership::schedule(&home);
        Ok::<(), MethodError>(())
    }
    .await;
    let mut status = json!({"type":kind,"updating":false});
    if let Err(error) = &result {
        status["error"] = json!(error.message);
    }
    core.events.push("geoUpdate", status);
    result?;
    Ok(json!(""))
}

pub(crate) struct UpdateClaim<'a> {
    core: &'a Core,
    key: String,
}
impl<'a> UpdateClaim<'a> {
    pub(crate) fn provider(core: &'a Core, name: &str) -> protocol::Result<Self> {
        Self::new(core, format!("provider:{name}")).ok_or_else(|| {
            provider_error("provider_updating", name, "external provider is updating")
        })
    }

    fn new(core: &'a Core, key: String) -> Option<Self> {
        if !core.updates.lock().insert(key.clone()) {
            return None;
        }
        Some(Self { core, key })
    }
}
impl Drop for UpdateClaim<'_> {
    fn drop(&mut self) {
        self.core.updates.lock().remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::{CandidateProvider, ProviderStage, MAX_HTTP_PROVIDER_CACHE_BYTES};
    use crate::profile::MAX_PROFILE_BYTES;
    use serde_json::json;
    use std::fs;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    #[test]
    fn unequal_or_oversized_existing_caches_stay_untouched() {
        let home = tempfile::tempdir().unwrap();
        let payload = vec![b'a'; 16 * 1024 + 1];
        let mut different = payload.clone();
        *different.last_mut().unwrap() = b'b';
        for (vehicle, limit, message) in [
            ("file", MAX_PROFILE_BYTES, "Profile exceeds 128 MiB"),
            (
                "http",
                MAX_HTTP_PROVIDER_CACHE_BYTES,
                "HTTP provider cache exceeds 256 MiB",
            ),
        ] {
            let path = home.path().join(vehicle);
            let provider = CandidateProvider {
                section: "rule-providers",
                name: "feed",
                mapping: &json!({"type": vehicle}),
                path: path.clone(),
            };
            fs::write(&path, &payload).unwrap();
            let mut stage = ProviderStage::default();
            stage
                .materialize(&provider, path.clone(), &payload)
                .unwrap();
            for expected in [&payload[..payload.len() - 1], different.as_slice()] {
                let error = stage
                    .materialize(&provider, path.clone(), expected)
                    .unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "Provider cache changed while preparing the candidate"
                );
            }
            assert_eq!(fs::read(&path).unwrap(), payload);

            let cache = fs::OpenOptions::new().write(true).open(&path).unwrap();
            cache.set_len(limit + 1).unwrap();
            let error = stage
                .materialize(&provider, path.clone(), &payload)
                .unwrap_err();
            assert_eq!(error.to_string(), message);
            drop(stage);
            assert_eq!(fs::metadata(&path).unwrap().len(), limit + 1);
        }
    }

    #[tokio::test]
    async fn rewrite_cache_limit_matches_http_fetch() {
        async fn fetch_error(declared: u64) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut headers = BufReader::new(&mut socket).lines();
                while !headers.next_line().await.unwrap().unwrap().is_empty() {}
                let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\n\r\n");
                socket.write_all(response.as_bytes()).await.unwrap();
            });
            let url = format!("http://{address}/provider");
            let error = meow_config::internal_http::fetch(&url, None, &[])
                .await
                .unwrap_err();
            peer.await.unwrap();
            error.to_string()
        }

        let limit = MAX_HTTP_PROVIDER_CACHE_BYTES;
        assert_eq!(
            fetch_error(limit).await,
            "response body length does not match Content-Length"
        );
        assert_eq!(
            fetch_error(limit + 1).await,
            format!("response exceeds max body size ({limit} bytes)")
        );
    }
}
