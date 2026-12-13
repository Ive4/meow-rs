pub mod http;
pub mod tls;

pub use http::sniff_http;
pub use tls::sniff_tls;

use ipnet::IpNet;
use smol_str::SmolStr;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SniffDecision {
    #[default]
    Default,
    Skip,
    OverrideDestination,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnifferAddressFilter {
    pub cidrs: Vec<IpNet>,
    pub rule_sets: Vec<SmolStr>,
}

/// Outcome of inspecting a bounded prefix before choosing an outbound.
pub enum SniffResult {
    Host(SmolStr),
    NeedMore,
    NoMatch,
}

impl SniffResult {
    pub fn into_host(self) -> Option<SmolStr> {
        match self {
            Self::Host(host) => Some(host),
            _ => None,
        }
    }
}

/// Processed sniffer configuration, built by `meow-config` from the
/// `sniffer:` YAML block and stored in `Config`. Consumed by `SnifferRuntime`
/// in `meow-listener`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnifferConfig {
    pub enable: bool,
    pub timeout: Duration,
    pub parse_pure_ip: bool,
    pub override_destination: bool,
    pub tls_override_destination: Option<bool>,
    pub http_override_destination: Option<bool>,
    pub quic_override_destination: Option<bool>,
    /// Destination ports on which to try TLS SNI extraction.
    pub tls_ports: Vec<u16>,
    /// Destination ports on which to try HTTP Host extraction.
    pub http_ports: Vec<u16>,
    /// UDP destination ports on which to read the SNI of QUIC Initials.
    pub quic_ports: Vec<u16>,
    /// Glob-style domain patterns; sniffed results matching these are discarded.
    pub skip_domain: Vec<SmolStr>,
    /// Glob-style domain patterns; hosts matching these bypass `parse_pure_ip`.
    pub force_domain: Vec<SmolStr>,
    pub skip_src_address: SnifferAddressFilter,
    pub skip_dst_address: SnifferAddressFilter,
}

impl Default for SnifferConfig {
    fn default() -> Self {
        Self {
            enable: false,
            timeout: Duration::from_millis(100),
            parse_pure_ip: true,
            override_destination: false,
            tls_override_destination: None,
            http_override_destination: None,
            quic_override_destination: None,
            tls_ports: vec![443, 8443],
            http_ports: vec![80, 8080, 8880],
            quic_ports: Vec::new(),
            skip_domain: Vec::new(),
            force_domain: Vec::new(),
            skip_src_address: SnifferAddressFilter::default(),
            skip_dst_address: SnifferAddressFilter::default(),
        }
    }
}
