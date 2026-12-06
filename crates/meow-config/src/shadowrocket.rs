//! Convert the supported routing sections of local Shadowrocket profiles.

use indexmap::IndexMap;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

const REFERENCE_BUILTINS: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP"];

#[derive(Clone, Copy)]
struct Location {
    line: usize,
    column: usize,
}

#[derive(Clone, Copy)]
struct Token<'a> {
    raw: &'a str,
    at: Location,
}

impl<'a> Token<'a> {
    fn value(self) -> String {
        let start = self.raw.chars().next();
        if matches!(start, Some('"' | '\''))
            && self.raw.len() >= 2
            && self.raw.ends_with(start.unwrap())
        {
            let inner = &self.raw[1..self.raw.len() - 1];
            let mut value = String::new();
            let mut chars = inner.chars().peekable();
            while let Some(ch) = chars.next() {
                if ch == '\\'
                    && chars
                        .peek()
                        .is_some_and(|c| *c == '\\' || Some(*c) == start)
                {
                    value.push(chars.next().expect("peeked character"));
                } else {
                    value.push(ch);
                }
            }
            value
        } else {
            self.raw.to_owned()
        }
    }

    fn part(self, offset: usize, raw: &'a str) -> Token<'a> {
        let leading = raw.len() - raw.trim_start().len();
        Token {
            raw: raw.trim(),
            at: Location {
                line: self.at.line,
                column: self.at.column
                    + self.raw[..offset].chars().count()
                    + raw[..leading].chars().count(),
            },
        }
    }

    fn assignment(self) -> Result<(Token<'a>, Token<'a>), Diagnostic> {
        let Some((left, right)) = self.raw.split_once('=') else {
            return Err(Diagnostic::error(self.at, "expected an assignment"));
        };
        let lhs = self.part(0, left);
        let rhs = self.part(left.len() + 1, right);
        if lhs.raw.is_empty() || rhs.raw.is_empty() {
            return Err(Diagnostic::error(
                self.at,
                "assignment requires a name and a value",
            ));
        }
        Ok((lhs, rhs))
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    pub line: usize,
    pub column: usize,
    pub blocking: bool,
    pub message: String,
}

impl Diagnostic {
    fn error(at: Location, message: impl Into<String>) -> Self {
        Self {
            line: at.line,
            column: at.column,
            blocking: true,
            message: message.into(),
        }
    }

    fn warning(at: Location, message: impl Into<String>) -> Self {
        Self {
            blocking: false,
            ..Self::error(at, message)
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    pub can_apply: bool,
    pub yaml: String,
    pub diagnostics: Vec<Diagnostic>,
}

impl ImportPreview {
    pub fn reject_validation(&mut self) {
        self.can_apply = false;
        self.diagnostics.push(Diagnostic::error(
            Location { line: 1, column: 1 },
            "the converted profile failed meow configuration validation",
        ));
    }
}

#[derive(Default, Serialize)]
#[serde(rename_all = "kebab-case")]
struct Profile {
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv6: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    proxies: Vec<Map<String, Value>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    proxy_groups: Vec<Map<String, Value>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rules: Vec<String>,
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    hosts: IndexMap<String, Value>,
}

#[derive(Default)]
struct Importer {
    profile: Profile,
    known: HashSet<String>,
    references: Vec<(String, Location)>,
    diagnostics: Vec<Diagnostic>,
    first_group: Option<Location>,
    final_rule: bool,
}

/// A read-only conversion. The CLI checks the resulting document with the
/// same offline loader as a regular configuration test before emitting YAML.
pub fn import_profile(input: &str) -> anyhow::Result<ImportPreview> {
    let mut importer = Importer::default();
    let mut section = String::new();
    for (index, line) in input.trim_start_matches('\u{feff}').lines().enumerate() {
        let leading = line.len() - line.trim_start().len();
        let raw = line.trim();
        let at = Location {
            line: index + 1,
            column: line[..leading].chars().count() + 1,
        };
        if raw.is_empty() || raw.starts_with(['#', ';']) || raw.starts_with("//") {
            continue;
        }
        if let Some(header) = raw.strip_prefix('[') {
            if let Some((name, tail)) = header.split_once(']') {
                let tail = tail.trim();
                if !name.trim().is_empty() && (tail.is_empty() || tail.starts_with(['#', ';'])) {
                    section = name.trim().to_ascii_lowercase();
                    continue;
                }
            }
            section.clear();
            importer
                .diagnostics
                .push(Diagnostic::error(at, "invalid section header"));
            continue;
        }
        let token = Token { raw, at };
        if let Err(issue) = importer.read(&section, token) {
            importer.diagnostics.push(issue);
        }
    }
    importer.finish()
}

impl Importer {
    fn read(&mut self, section: &str, line: Token<'_>) -> Result<(), Diagnostic> {
        match section {
            "proxy" => {
                let (name, contents) = line.assignment()?;
                self.add_proxy(name, contents)
            }
            "proxy group" => {
                let (name, contents) = line.assignment()?;
                self.add_group(name, contents)
            }
            "rule" => self.add_rule(line),
            "host" | "hosts" => {
                let (name, value) = line.assignment()?;
                let domain = name.value().to_ascii_lowercase();
                if !meow_common::is_valid_host(&domain)
                    || meow_common::metadata_ip_literal(domain.trim_end_matches('.')).is_some()
                {
                    return Err(Diagnostic::error(
                        name.at,
                        "Hosts keys must be exact hostnames",
                    ));
                }
                let records = tokens(value)?
                    .into_iter()
                    .map(|address| {
                        address.value().parse::<IpAddr>().map_err(|_| {
                            Diagnostic::error(address.at, "Hosts supports static IP addresses")
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let mapped = match records.as_slice() {
                    [one] => json!(one.to_string()),
                    _ => json!(records.iter().map(ToString::to_string).collect::<Vec<_>>()),
                };
                let domain = domain.trim_end_matches('.').to_owned();
                if self.profile.hosts.contains_key(&domain) {
                    return Err(Diagnostic::error(name.at, "duplicate Hosts key"));
                }
                self.profile.hosts.insert(domain, mapped);
                Ok(())
            }
            "general" => {
                let (key, value) = line.assignment()?;
                let setting = key.value().to_ascii_lowercase();
                match setting.as_str() {
                    "ipv6" if self.profile.ipv6.is_none() => {
                        let fields = tokens(value)?;
                        let [value] = fields.as_slice() else {
                            return Err(Diagnostic::error(value.at, "ipv6 requires one value"));
                        };
                        self.profile.ipv6 = Some(boolean(*value)?);
                    }
                    "ipv6" => return Err(Diagnostic::error(key.at, "duplicate ipv6 setting")),
                    "name" | "description" | "author" | "version" | "loglevel" | "log-level" => {
                        self.diagnostics
                            .push(Diagnostic::warning(key.at, "profile metadata is omitted"));
                    }
                    _ => {
                        return Err(Diagnostic::error(
                            key.at,
                            "General setting needs a compatible meow configuration",
                        ))
                    }
                }
                Ok(())
            }
            "" => Err(Diagnostic::error(
                line.at,
                "entry must belong to a profile section",
            )),
            _ => Err(Diagnostic::error(
                line.at,
                "section entry has no equivalent in the importer",
            )),
        }
    }

    fn add_proxy(&mut self, name: Token<'_>, input: Token<'_>) -> Result<(), Diagnostic> {
        let fields = tokens(input)?;
        let [kind, server, port, options @ ..] = fields.as_slice() else {
            return Err(Diagnostic::error(
                input.at,
                "proxy requires protocol, server and port",
            ));
        };
        let kind_name = kind.value().to_ascii_lowercase();
        let protocol = match kind_name.as_str() {
            "ss" | "shadowsocks" => "ss",
            "trojan" => "trojan",
            "vmess" => "vmess",
            "vless" => "vless",
            "hysteria2" | "hy2" => "hysteria2",
            _ => return Err(Diagnostic::error(kind.at, "unsupported proxy protocol")),
        };
        let hostname = server.value();
        if !meow_common::is_valid_host(&hostname) {
            return Err(Diagnostic::error(server.at, "invalid proxy server address"));
        }
        let port_value = port
            .value()
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| Diagnostic::error(port.at, "proxy port must be between 1 and 65535"))?;
        let label = self.check_name(name)?;
        let mut node = Map::from_iter([
            ("name".into(), json!(label)),
            ("type".into(), json!(protocol)),
            ("server".into(), json!(hostname)),
            ("port".into(), json!(port_value)),
        ]);
        let mut options = Options::parse(options)?;
        let (secret_aliases, secret_key): (&[&str], _) = match protocol {
            "vmess" | "vless" => (&["uuid", "password"], "uuid"),
            "hysteria2" => (&["auth", "password"], "password"),
            _ => (&["password"], "password"),
        };
        node.insert(
            secret_key.into(),
            json!(options.require(secret_aliases, input.at)?.value()),
        );
        options.set_bool(&mut node, &["udp", "udp-relay"], "udp")?;

        if protocol == "ss" {
            node.insert(
                "cipher".into(),
                json!(options
                    .require(&["method", "encrypt-method", "cipher"], input.at)?
                    .value()),
            );
            for key in ["plugin", "obfs"] {
                if let Some(option) = options.take(&[key])? {
                    if !option.value().eq_ignore_ascii_case("none") {
                        return Err(Diagnostic::error(
                            option.at,
                            "Shadowsocks plugin or obfuscation has no equivalent in the importer",
                        ));
                    }
                }
            }
        } else {
            configure_tls(protocol, &mut options, &mut node)?;
            match protocol {
                "hysteria2" => configure_hysteria2(&mut options, &mut node)?,
                "trojan" | "vmess" | "vless" => {
                    configure_transport(protocol, &mut options, &mut node)?;
                }
                _ => unreachable!("proxy protocol was checked"),
            }
            if protocol == "vmess" {
                options.set_text(&mut node, &["method", "cipher"], "cipher")?;
                if let Some(alter_id) = options.take(&["alterid", "alter-id"])? {
                    node.insert(
                        "alterId".into(),
                        json!(unsigned(alter_id, u16::MAX.into())?),
                    );
                }
            }
            if protocol == "vless" {
                options.set_text(&mut node, &["flow"], "flow")?;
                if let Some(encryption) = options.take(&["encryption"])? {
                    if !encryption.value().eq_ignore_ascii_case("none") {
                        return Err(Diagnostic::error(
                            encryption.at,
                            "unsupported VLESS encryption",
                        ));
                    }
                }
            }
        }

        self.diagnostics
            .extend(options.untranslated("proxy option"));
        let node_for_parser: HashMap<_, _> = node.clone().into_iter().collect();
        crate::proxy_parser::parse_proxy(&node_for_parser, self.profile.ipv6.unwrap_or(true))
            .map_err(|_| {
                Diagnostic::error(
                    name.at,
                    "proxy fields are invalid or this build lacks the protocol",
                )
            })?;
        self.known.insert(label);
        self.profile.proxies.push(node);
        Ok(())
    }

    fn add_group(&mut self, name: Token<'_>, input: Token<'_>) -> Result<(), Diagnostic> {
        let fields = tokens(input)?;
        let [kind, rest @ ..] = fields.as_slice() else {
            return Err(Diagnostic::error(input.at, "proxy group requires a type"));
        };
        let group_type = kind.value().to_ascii_lowercase();
        if !matches!(group_type.as_str(), "select" | "url-test" | "fallback") {
            return Err(Diagnostic::error(kind.at, "unsupported proxy group type"));
        }
        let label = self.check_name(name)?;
        let mut members = Vec::new();
        let mut options = Vec::new();
        for token in rest {
            if token.raw.contains('=') {
                options.push(*token);
            } else {
                members.push(self.reference(token.value(), token.at));
            }
        }
        if members.is_empty() {
            return Err(Diagnostic::error(
                input.at,
                "proxy group requires at least one named member",
            ));
        }
        let mut group = Map::from_iter([
            ("name".into(), json!(label)),
            ("type".into(), json!(group_type)),
            ("proxies".into(), json!(members)),
        ]);
        let mut options = Options::parse(&options)?;
        options.set_bool(&mut group, &["hidden"], "hidden")?;
        if group_type != "select" {
            if let Some(url) = options.take(&["url"])? {
                let raw_url = url.value();
                if !url::Url::parse(&raw_url)
                    .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host().is_some())
                {
                    return Err(Diagnostic::error(
                        url.at,
                        "group test URL must be HTTP or HTTPS",
                    ));
                }
                group.insert("url".into(), json!(raw_url));
            }
            if let Some(interval) = options.take(&["interval"])? {
                group.insert(
                    "interval".into(),
                    json!(unsigned(interval, u32::MAX.into())?),
                );
            }
            if let Some(timeout) = options.take(&["timeout"])? {
                let seconds = unsigned(timeout, u32::MAX.into())?;
                group.insert("timeout".into(), json!(seconds * 1000));
            }
            if group_type == "url-test" {
                if let Some(tolerance) = options.take(&["tolerance"])? {
                    group.insert(
                        "tolerance".into(),
                        json!(unsigned(tolerance, u16::MAX.into())?),
                    );
                }
            }
        }
        self.diagnostics
            .extend(options.untranslated("proxy group option"));
        self.first_group.get_or_insert(name.at);
        self.known.insert(label);
        self.profile.proxy_groups.push(group);
        Ok(())
    }

    fn add_rule(&mut self, line: Token<'_>) -> Result<(), Diagnostic> {
        let fields = tokens(line)?;
        let kind = fields[0].value().to_ascii_uppercase();
        let rule = if kind == "FINAL" {
            let [_, action] = &fields[..] else {
                return Err(Diagnostic::error(line.at, "FINAL requires one policy"));
            };
            self.final_rule = true;
            format!("MATCH,{}", self.reference(action.value(), action.at))
        } else {
            let [_, value, action, flags @ ..] = &fields[..] else {
                return Err(Diagnostic::error(
                    line.at,
                    "rule requires a value and a policy",
                ));
            };
            let network_rule = matches!(kind.as_str(), "IP-CIDR" | "IP-CIDR6" | "GEOIP");
            if !network_rule
                && !matches!(kind.as_str(), "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD")
            {
                return Err(Diagnostic::error(line.at, "unsupported rule type"));
            }
            if !flags.is_empty()
                && (!network_rule
                    || flags.len() != 1
                    || !flags[0].raw.eq_ignore_ascii_case("no-resolve"))
            {
                return Err(Diagnostic::error(flags[0].at, "unsupported rule option"));
            }
            let payload = value.value();
            if payload.contains(',') {
                return Err(Diagnostic::error(
                    value.at,
                    "rule values cannot contain a comma",
                ));
            }
            let valid_payload = match kind.as_str() {
                "DOMAIN" | "DOMAIN-SUFFIX" => {
                    meow_common::is_valid_host(&payload) && payload.parse::<IpAddr>().is_err()
                }
                "IP-CIDR" => payload.parse::<ipnet::Ipv4Net>().is_ok(),
                "IP-CIDR6" => payload.parse::<ipnet::Ipv6Net>().is_ok(),
                "GEOIP" => {
                    !payload.is_empty() && payload.bytes().all(|b| b.is_ascii_alphanumeric())
                }
                _ => !payload.is_empty(),
            };
            if !valid_payload {
                return Err(Diagnostic::error(value.at, "invalid rule value"));
            }
            let action = self.reference(action.value(), action.at);
            let modifier = if flags.is_empty() { "" } else { ",no-resolve" };
            format!("{kind},{payload},{action}{modifier}")
        };
        self.profile.rules.push(rule);
        Ok(())
    }

    fn check_name(&self, name: Token<'_>) -> Result<String, Diagnostic> {
        let label = name.value();
        let uppercase = label.to_ascii_uppercase();
        if label.is_empty()
            || label.trim() != label
            || label.contains(',')
            || label.contains(char::is_control)
            || crate::BUILTIN_ADAPTER_NAMES.contains(&uppercase.as_str())
            || uppercase == "GLOBAL"
        {
            return Err(Diagnostic::error(name.at, "invalid or reserved proxy name"));
        }
        if self.known.contains(&label) {
            return Err(Diagnostic::error(name.at, "duplicate proxy or group name"));
        }
        Ok(label)
    }

    fn reference(&mut self, name: String, at: Location) -> String {
        let uppercase = name.to_ascii_uppercase();
        if REFERENCE_BUILTINS.contains(&uppercase.as_str()) {
            if uppercase == "REJECT" {
                self.diagnostics.push(Diagnostic::warning(
                    at,
                    "REJECT retains blocking. The response to the client can differ.",
                ));
            }
            return uppercase;
        }
        self.references.push((name.clone(), at));
        name
    }

    fn finish(mut self) -> anyhow::Result<ImportPreview> {
        for (name, at) in self.references {
            if !self.known.contains(&name) {
                self.diagnostics.push(Diagnostic::error(
                    at,
                    "policy references an undeclared proxy or group",
                ));
            }
        }
        if !self.final_rule {
            self.diagnostics.push(Diagnostic::error(
                Location { line: 1, column: 1 },
                "declare FINAL with an explicit default policy",
            ));
        }
        let groups: Vec<crate::raw::RawProxyGroup> =
            serde_json::from_value(json!(self.profile.proxy_groups))?;
        if crate::reject_declared_group_cycles(&groups).is_err() {
            if let Some(at) = self.first_group {
                self.diagnostics.push(Diagnostic::error(
                    at,
                    "proxy groups contain a dependency cycle",
                ));
            }
        }
        self.diagnostics.sort_by_key(|d| (d.line, d.column));
        let can_apply = !self.diagnostics.iter().any(|d| d.blocking);
        let yaml = serde_saphyr::to_string(&self.profile)?;
        Ok(ImportPreview {
            can_apply,
            yaml,
            diagnostics: self.diagnostics,
        })
    }
}

struct Options<'a> {
    entries: Vec<(String, Token<'a>)>,
}

impl<'a> Options<'a> {
    fn parse(fields: &[Token<'a>]) -> Result<Self, Diagnostic> {
        let entries = fields
            .iter()
            .map(|field| {
                let (key, value) = field.assignment()?;
                Ok((key.raw.to_ascii_lowercase(), value))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { entries })
    }

    fn take(&mut self, aliases: &[&str]) -> Result<Option<Token<'a>>, Diagnostic> {
        let mut value = None;
        self.entries.retain(|(key, entry)| {
            if aliases.contains(&key.as_str()) {
                if value.is_some() {
                    return true;
                }
                value = Some(*entry);
                return false;
            }
            true
        });
        if let Some((_, duplicate)) = self
            .entries
            .iter()
            .find(|(key, _)| aliases.contains(&key.as_str()))
        {
            return Err(Diagnostic::error(
                duplicate.at,
                "conflicting or duplicate options",
            ));
        }
        Ok(value)
    }

    fn require(&mut self, aliases: &[&str], at: Location) -> Result<Token<'a>, Diagnostic> {
        self.take(aliases)?
            .filter(|value| !value.value().is_empty())
            .ok_or_else(|| Diagnostic::error(at, format!("missing {}", aliases[0])))
    }

    fn set_text(
        &mut self,
        output: &mut Map<String, Value>,
        aliases: &[&str],
        key: &str,
    ) -> Result<(), Diagnostic> {
        if let Some(token) = self.take(aliases)? {
            let value = token.value();
            if value.is_empty() {
                return Err(Diagnostic::error(
                    token.at,
                    format!("{key} requires a value"),
                ));
            }
            output.insert(key.to_owned(), json!(value));
        }
        Ok(())
    }

    fn set_bool(
        &mut self,
        output: &mut Map<String, Value>,
        aliases: &[&str],
        key: &str,
    ) -> Result<(), Diagnostic> {
        if let Some(token) = self.take(aliases)? {
            output.insert(key.to_owned(), json!(boolean(token)?));
        }
        Ok(())
    }

    fn untranslated(self, kind: &str) -> Vec<Diagnostic> {
        self.entries
            .into_iter()
            .map(move |(key, value)| {
                let label = key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
                let message = if label {
                    format!("unsupported {kind} '{key}'")
                } else {
                    format!("unsupported {kind}")
                };
                Diagnostic::error(value.at, message)
            })
            .collect()
    }
}

fn configure_tls(
    protocol: &str,
    options: &mut Options<'_>,
    node: &mut Map<String, Value>,
) -> Result<(), Diagnostic> {
    if let Some(tls) = options.take(&["tls"])? {
        let enabled = boolean(tls)?;
        if matches!(protocol, "trojan" | "hysteria2") && !enabled {
            return Err(Diagnostic::error(tls.at, "this protocol requires TLS"));
        }
        if matches!(protocol, "vmess" | "vless") {
            node.insert("tls".into(), json!(enabled));
        }
    }
    let sni_key = if matches!(protocol, "vmess" | "vless") {
        "servername"
    } else {
        "sni"
    };
    options.set_text(node, &["peer", "sni", "servername"], sni_key)?;
    options.set_bool(
        node,
        &["allowinsecure", "allow-insecure", "skip-cert-verify"],
        "skip-cert-verify",
    )?;
    if let Some(alpn) = options.take(&["alpn"])? {
        let protocols = alpn.value();
        let values: Vec<_> = protocols.split(',').map(str::trim).collect();
        if values.iter().any(|v| v.is_empty()) {
            return Err(Diagnostic::error(alpn.at, "invalid ALPN list"));
        }
        node.insert("alpn".into(), json!(values));
    }
    Ok(())
}

fn configure_transport(
    protocol: &str,
    options: &mut Options<'_>,
    node: &mut Map<String, Value>,
) -> Result<(), Diagnostic> {
    let Some(network) = options.take(&["obfs", "network", "transport"])? else {
        return Ok(());
    };
    match network.value().to_ascii_lowercase().as_str() {
        "tcp" | "none" => {}
        "websocket" | "ws" => {
            node.insert("network".into(), json!("ws"));
            let mut ws = Map::new();
            options.set_text(&mut ws, &["obfs-uri", "ws-path"], "path")?;
            if let Some(host) = options.take(&["obfs-host", "ws-host"])? {
                let value = host.value();
                if value.is_empty() {
                    return Err(Diagnostic::error(
                        host.at,
                        "WebSocket Host requires a value",
                    ));
                }
                ws.insert("headers".into(), json!({"Host": value}));
            }
            if !ws.is_empty() {
                node.insert("ws-opts".into(), Value::Object(ws));
            }
        }
        "grpc" if protocol != "vmess" => {
            node.insert("network".into(), json!("grpc"));
            let mut grpc = Map::new();
            options.set_text(&mut grpc, &["grpc-service-name"], "grpc-service-name")?;
            if !grpc.is_empty() {
                node.insert("grpc-opts".into(), Value::Object(grpc));
            }
        }
        _ => return Err(Diagnostic::error(network.at, "unsupported proxy transport")),
    }
    Ok(())
}

fn configure_hysteria2(
    options: &mut Options<'_>,
    node: &mut Map<String, Value>,
) -> Result<(), Diagnostic> {
    let obfs = options.take(&["obfs"])?;
    let mode = obfs.map(|token| (token.value().to_ascii_lowercase(), token.at));
    let password = options.take(&["obfsparam", "obfs-password"])?;
    match (mode, password) {
        (None, None) => {}
        (Some((mode, _)), None) if mode == "none" => {}
        (Some((mode, _)), Some(password)) if mode == "salamander" => {
            node.insert("obfs".into(), json!("salamander"));
            node.insert("obfs-password".into(), json!(password.value()));
        }
        (None, Some(password)) => {
            node.insert("obfs".into(), json!("salamander"));
            node.insert("obfs-password".into(), json!(password.value()));
        }
        (Some((_, at)), _) => {
            return Err(Diagnostic::error(
                at,
                "unsupported or incomplete Hysteria2 obfuscation",
            ))
        }
    }
    Ok(())
}

fn unsigned(token: Token<'_>, max: u64) -> Result<u64, Diagnostic> {
    token
        .value()
        .parse::<u64>()
        .ok()
        .filter(|n| *n <= max)
        .ok_or_else(|| Diagnostic::error(token.at, "invalid unsigned number"))
}

fn boolean(token: Token<'_>) -> Result<bool, Diagnostic> {
    match token.value().to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(Diagnostic::error(token.at, "expected true, false, 1 or 0")),
    }
}

fn tokens(input: Token<'_>) -> Result<Vec<Token<'_>>, Diagnostic> {
    let mut values = Vec::new();
    let mut start = 0;
    let mut end = input.raw.len();
    let mut quote = None;
    let mut escaped = false;
    let mut closed_quote = false;
    for (index, ch) in input.raw.char_indices() {
        if let Some(mark) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == mark {
                quote = None;
                closed_quote = true;
            }
            continue;
        }
        if ch == ',' {
            values.push(input.part(start, &input.raw[start..index]));
            start = index + ch.len_utf8();
            closed_quote = false;
        } else if matches!(ch, '#' | ';') && input.raw[..index].ends_with(char::is_whitespace) {
            end = index;
            break;
        } else if closed_quote && !ch.is_whitespace() {
            return Err(Diagnostic::error(
                input.part(index, &input.raw[index..]).at,
                "unexpected text after quoted value",
            ));
        } else if matches!(ch, '"' | '\'') {
            let prefix = input.raw[start..index].trim();
            if prefix.is_empty()
                || prefix
                    .split_once('=')
                    .is_some_and(|(_, value)| value.trim().is_empty())
            {
                quote = Some(ch);
            }
        }
    }
    if quote.is_some() {
        return Err(Diagnostic::error(
            input.part(start, &input.raw[start..]).at,
            "unterminated quoted value",
        ));
    }
    values.push(input.part(start, &input.raw[start..end]));
    if let Some(empty) = values.iter().find(|token| token.raw.is_empty()) {
        return Err(Diagnostic::error(empty.at, "empty field"));
    }
    Ok(values)
}
