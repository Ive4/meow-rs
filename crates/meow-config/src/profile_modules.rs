//! Compose the rule and resolver sections of an ordered configuration profile.

use std::borrow::Cow;
use std::collections::HashSet;

use anyhow::{bail, Result};
use indexmap::IndexMap;
use serde::Serialize;

use crate::raw::{RawConfig, RawDns, RawHosts, RawProfileModule};

pub(crate) fn active(raw: &RawConfig) -> impl DoubleEndedIterator<Item = &RawProfileModule> {
    raw.profile_modules
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|module| module.enabled)
}

pub(crate) fn validate(raw: &RawConfig) -> Result<()> {
    let mut names = HashSet::new();
    for module in raw.profile_modules.as_deref().unwrap_or_default() {
        if module.name.is_empty() || module.name.trim() != module.name {
            bail!("profile-modules: names must be nonempty and unpadded");
        }
        if !names.insert(module.name.as_str()) {
            bail!("profile-modules: duplicate name '{}'", module.name);
        }
        if let Some(dns) = &module.dns {
            if let Some(field) = dns.extra.keys().next() {
                bail!(
                    "profile module '{}': unknown DNS field '{field}'",
                    module.name
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn dns_field<'a, T>(
    raw: &'a RawConfig,
    read: impl Fn(&'a RawDns) -> Option<T>,
) -> Option<T> {
    active(raw)
        .filter_map(|module| module.dns.as_ref())
        .find_map(&read)
        .or_else(|| raw.dns.as_ref().and_then(read))
}

pub(crate) fn has_dns_overrides(raw: &RawConfig) -> bool {
    active(raw).any(|module| module.dns.is_some() || module.hosts.is_some())
}

#[derive(Serialize)]
pub struct ProfileSections {
    pub rules: Option<Vec<String>>,
    pub hosts: Option<RawHosts>,
    pub dns: Option<RawDns>,
}

impl ProfileSections {
    fn compose(raw: &RawConfig) -> Self {
        let rules = if active(raw).any(|module| module.rules.is_some()) {
            let rules = active(raw)
                .filter_map(|module| module.rules.as_ref())
                .chain(raw.rules.as_ref())
                .flatten()
                .cloned()
                .collect();
            Some(rules)
        } else {
            raw.rules.clone()
        };
        let mut hosts = raw.hosts.clone();
        let mut dns = raw.dns.clone();
        for module in active(raw).rev() {
            if let Some(layer) = &module.hosts {
                // Hosts' same-slot resolution is document-last. Append the
                // higher layer so the runtime also honors its winning aliases.
                let hosts = hosts.get_or_insert_with(IndexMap::new);
                hosts.retain(|key, _| !layer.contains_key(key));
                hosts.extend(
                    layer
                        .iter()
                        .map(|(key, value)| (key.clone(), value.clone())),
                );
            }
            if let Some(layer) = &module.dns {
                dns = Some(overlay_dns(dns.unwrap_or_default(), layer.clone()));
            }
        }
        Self { rules, hosts, dns }
    }

    /// Install the composed sections and return the original fields, which
    /// are still the editable document written back by configuration APIs.
    pub(crate) fn swap_into(mut self, raw: &mut RawConfig) -> Self {
        std::mem::swap(&mut self.rules, &mut raw.rules);
        std::mem::swap(&mut self.hosts, &mut raw.hosts);
        std::mem::swap(&mut self.dns, &mut raw.dns);
        self
    }
}

#[derive(Serialize)]
pub struct Preview<'a> {
    pub modules: &'a [RawProfileModule],
    #[serde(flatten)]
    pub effective: ProfileSections,
}

pub fn preview(raw: &RawConfig) -> Result<Preview<'_>> {
    validate(raw)?;
    Ok(Preview {
        modules: raw.profile_modules.as_deref().unwrap_or_default(),
        effective: ProfileSections::compose(raw),
    })
}

pub(crate) fn apply(raw: &mut RawConfig) -> Result<Option<ProfileSections>> {
    validate(raw)?;
    if active(raw).next().is_none() {
        return Ok(None);
    }
    Ok(Some(ProfileSections::compose(raw).swap_into(raw)))
}

/// Build a resolved document for a single admission or runtime comparison.
/// Keep the input available for editing and persistence.
pub fn effective_config(raw: &RawConfig) -> Result<Cow<'_, RawConfig>> {
    validate(raw)?;
    if active(raw).next().is_none() {
        return Ok(Cow::Borrowed(raw));
    }
    let mut effective = raw.clone();
    ProfileSections::compose(raw).swap_into(&mut effective);
    Ok(Cow::Owned(effective))
}

fn overlay_dns(base: RawDns, high: RawDns) -> RawDns {
    // Keep these mappings typed. In particular, round-tripping through a
    // JSON map would lose the priority order of nameserver-policy keys.
    let nameserver_policy = match (high.nameserver_policy, base.nameserver_policy) {
        (Some(mut high), Some(base)) => {
            for (key, value) in base {
                high.entry(key).or_insert(value);
            }
            Some(high)
        }
        (high, base) => high.or(base),
    };
    RawDns {
        enable: high.enable.or(base.enable),
        nftset: high.nftset.or(base.nftset),
        listen: high.listen.or(base.listen),
        enhanced_mode: high.enhanced_mode.or(base.enhanced_mode),
        fake_ip_range: high.fake_ip_range.or(base.fake_ip_range),
        fake_ip_range6: high.fake_ip_range6.or(base.fake_ip_range6),
        fake_ip_filter_mode: high.fake_ip_filter_mode.or(base.fake_ip_filter_mode),
        store_fake_ip: high.store_fake_ip.or(base.store_fake_ip),
        default_nameserver: high.default_nameserver.or(base.default_nameserver),
        nameserver: high.nameserver.or(base.nameserver),
        fallback: high.fallback.or(base.fallback),
        proxy_server_nameserver: high
            .proxy_server_nameserver
            .or(base.proxy_server_nameserver),
        proxy_server_nameserver_policy: high
            .proxy_server_nameserver_policy
            .or(base.proxy_server_nameserver_policy),
        direct_nameserver: high.direct_nameserver.or(base.direct_nameserver),
        direct_nameserver_follow_policy: high
            .direct_nameserver_follow_policy
            .or(base.direct_nameserver_follow_policy),
        respect_rules: high.respect_rules.or(base.respect_rules),
        fake_ip_filter: high.fake_ip_filter.or(base.fake_ip_filter),
        use_hosts: high.use_hosts.or(base.use_hosts),
        use_system_hosts: high.use_system_hosts.or(base.use_system_hosts),
        nameserver_policy,
        response_rules: high.response_rules.or(base.response_rules),
        nameserver_policy_exclusive: high
            .nameserver_policy_exclusive
            .or(base.nameserver_policy_exclusive),
        fallback_filter: high.fallback_filter.or(base.fallback_filter),
        prefer_h3: high.prefer_h3.or(base.prefer_h3),
        extra: base.extra,
    }
}
