use anyhow::{Context as _, Result};
use std::io::Read as _;

const MAX_DECRYPTED_BYTES: u64 = 128 * 1024 * 1024;

fn identities(secret: &str) -> Result<Vec<Box<dyn age::Identity>>> {
    let mut identities: Vec<Box<dyn age::Identity>> = Vec::new();
    for line in secret.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("AGE-SECRET-KEY-PQ-1") {
            identities.push(Box::new(
                line.parse::<age::pq::Identity>()
                    .map_err(|_| anyhow::anyhow!("invalid age secret key"))?,
            ));
        } else {
            identities.push(Box::new(
                line.parse::<age::x25519::Identity>()
                    .map_err(|_| anyhow::anyhow!("invalid age secret key"))?,
            ));
        }
    }
    anyhow::ensure!(!identities.is_empty(), "requires an age secret key");
    Ok(identities)
}

pub fn decrypt(ciphertext: &[u8], secret: &str) -> Result<Vec<u8>> {
    let identities = identities(secret)?;
    let reader = age::armor::ArmoredReader::new(ciphertext);
    let decryptor = age::Decryptor::new_buffered(reader).context("age decryption failed")?;
    let reader = decryptor
        .decrypt(identities.iter().map(Box::as_ref))
        .context("age decryption failed")?;
    let mut plaintext = Vec::new();
    reader
        .take(MAX_DECRYPTED_BYTES + 1)
        .read_to_end(&mut plaintext)
        .context("age decryption failed")?;
    anyhow::ensure!(
        plaintext.len() as u64 <= MAX_DECRYPTED_BYTES,
        "decrypted configuration exceeds 128 MiB"
    );
    Ok(plaintext)
}

pub fn register_provider_codec() {
    use meow_config::proxy_provider::{set_provider_age_codec, ProviderAgeCodec};
    let _ = set_provider_age_codec(ProviderAgeCodec {
        validate: |key| identities(key).is_ok(),
        decrypt: |bytes, key| decrypt(bytes, key).ok(),
    });
}
