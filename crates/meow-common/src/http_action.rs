//! Prepared HTTP actions shared by the configuration and inbound crates.

/// One ordered URL matcher and the response prepared at admission.
pub struct HttpActionRule {
    pub matcher: regex::Regex,
    pub response_head: Vec<u8>,
    pub response_body: Vec<u8>,
}
