use boring::ssl::{SslContextBuilder, SslMethod, SslVerifyMode};
use boring::x509::{X509StoreContextRef, X509};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

#[cfg(any(feature = "hysteria", feature = "tuic"))]
pub(crate) fn client_context(
    insecure: bool,
    pin: Option<[u8; 32]>,
) -> Result<SslContextBuilder, String> {
    client_context_with_options(insecure, pin, None, &[])
}

pub(crate) fn client_context_with_options(
    insecure: bool,
    pin: Option<[u8; 32]>,
    verify_ip: Option<IpAddr>,
    extra_roots: &[&X509],
) -> Result<SslContextBuilder, String> {
    let mut ssl = SslContextBuilder::new(SslMethod::tls())
        .map_err(|e| format!("boring SslContextBuilder: {e}"))?;

    match server_cert_verifier(insecure, pin) {
        CertVerifier::Pin(expected) => {
            ssl.set_verify_callback(SslVerifyMode::PEER, move |_preverify_ok, ctx| {
                leaf_matches_pin(ctx, &expected)
            });
        }
        CertVerifier::Insecure => ssl.set_verify(SslVerifyMode::NONE),
        CertVerifier::WebPki => {
            seed_roots(&mut ssl, verify_ip, extra_roots)?;
            ssl.set_verify_callback(
                SslVerifyMode::PEER,
                meow_transport::tls::distrust::verify_callback,
            );
        }
    }

    Ok(ssl)
}

/// How the server certificate is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertVerifier {
    /// Trust exactly the certificate whose DER SHA-256 digest matches.
    Pin([u8; 32]),
    /// `skip-cert-verify` without a pin: accept anything.
    Insecure,
    /// Chain and hostname validation against the bundled Mozilla roots.
    WebPki,
}

/// Pick the certificate verifier for a client config.
///
/// A configured fingerprint remains mandatory even when `insecure` is set.
///
/// A leaf pin replaces chain and hostname validation in meow-rs, matching
/// mihomo's leaf-fingerprint path and allowing self-signed certificates.
/// Hysteria's CLI differs: its pin is an additional leaf check, while its
/// `insecure` setting independently controls chain and hostname validation.
pub(crate) fn server_cert_verifier(insecure: bool, pin: Option<[u8; 32]>) -> CertVerifier {
    match (pin, insecure) {
        (Some(expected), _) => CertVerifier::Pin(expected),
        (None, true) => CertVerifier::Insecure,
        (None, false) => CertVerifier::WebPki,
    }
}

/// BoringSSL verify callback for a leaf pin (`fingerprint` / `pin-sha256`).
///
/// BoringSSL invokes the callback once per chain position and once per
/// verification error, passing its own verdict as `preverify_ok`. That verdict
/// is ignored: a pinned self-signed certificate fails chain building, and the
/// SNI need not match either. Positions above the leaf are accepted so
/// verification reaches depth 0, where only the end-entity digest decides.
/// Unrelated certificates appended to the chain therefore cannot satisfy the
/// pin. Possession of the private key is still proven: BoringSSL checks the
/// `CertificateVerify` signature independently of this callback.
fn leaf_matches_pin(ctx: &mut X509StoreContextRef, expected: &[u8; 32]) -> bool {
    if ctx.error_depth() != 0 {
        return true;
    }
    let leaf = ctx
        .chain()
        .and_then(|chain| chain.get(0))
        .or_else(|| ctx.current_cert());
    let Some(leaf) = leaf else {
        return false;
    };
    let Ok(der) = leaf.to_der() else {
        return false;
    };
    Sha256::digest(&der).as_slice() == expected
}

/// Seed the BoringSSL verify store with the Mozilla CA bundle. The default
/// store is empty. A context is built per QUIC connection, so the roots come
/// pre-parsed and shared (`meow_transport::tls::mozilla_roots`): parsing
/// ~120 certificates each time cost CPU per connect and kept a private copy
/// alive with every connection.
fn seed_roots(
    ssl: &mut SslContextBuilder,
    verify_ip: Option<IpAddr>,
    extra_roots: &[&X509],
) -> Result<(), String> {
    let mut store = boring::x509::store::X509StoreBuilder::new()
        .map_err(|e| format!("X509StoreBuilder: {e}"))?;
    for x509 in meow_transport::tls::mozilla_roots() {
        store
            .add_cert(x509.clone())
            .map_err(|e| format!("root store add_cert: {e}"))?;
    }
    for x509 in extra_roots {
        store
            .add_cert((*x509).clone())
            .map_err(|e| format!("extra root add_cert: {e}"))?;
    }
    if let Some(ip) = verify_ip {
        store
            .verify_param_mut()
            .set_ip(ip)
            .map_err(|e| format!("verify IP {ip}: {e}"))?;
    }
    ssl.set_cert_store_builder(store);
    Ok(())
}

pub(crate) fn parse_sha256_pin(raw: &str) -> Result<Option<[u8; 32]>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let without_prefix = raw
        .strip_prefix("sha256=")
        .or_else(|| raw.strip_prefix("SHA256="))
        .unwrap_or(raw);
    let normalized: String = without_prefix
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':')
        .flat_map(char::to_lowercase)
        .collect();
    if normalized.len() != 64 || !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("pin-sha256/fingerprint must be a SHA-256 hex digest".into());
    }
    let decoded =
        hex::decode(normalized).map_err(|e| format!("invalid SHA-256 fingerprint: {e}"))?;
    let mut pin = [0u8; 32];
    pin.copy_from_slice(&decoded);
    Ok(Some(pin))
}
