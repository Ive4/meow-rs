#![forbid(unsafe_code)]

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

mod age_identity;
pub mod backup_envelope;
pub mod links;

pub const MAX_PROFILE_BYTES: u64 = 128 * 1024 * 1024;

pub fn is_age_payload(bytes: &[u8]) -> bool {
    bytes.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
        || bytes.starts_with(b"age-encryption.org/v1")
}

fn age_identities(secret: &str) -> Result<Vec<Box<dyn age::Identity>>> {
    let identities = secret
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(age_identity::parse)
        .collect::<Result<Vec<_>>>()?;
    if identities.is_empty() {
        bail!("An age secret key is required to decrypt this profile");
    }
    Ok(identities)
}

pub fn valid_age_identity(secret: &str) -> bool {
    age_identities(secret).is_ok()
}

pub fn decrypt_bytes(bytes: &[u8], secret: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    if !is_age_payload(bytes) {
        return Ok(bytes.to_vec());
    }
    let identities = age_identities(secret)?;
    let input = age::armor::ArmoredReader::new(bytes);
    let decryptor = age::Decryptor::new(input)?;
    let reader = decryptor.decrypt(identities.iter().map(Box::as_ref))?;
    let mut output = Vec::new();
    reader
        .take(MAX_PROFILE_BYTES + 1)
        .read_to_end(&mut output)?;
    if output.len() as u64 > MAX_PROFILE_BYTES {
        bail!("Decrypted profile exceeds 128 MiB");
    }
    Ok(output)
}

pub fn parse(text: &str) -> Result<Value> {
    let text = text.trim_start_matches('\u{feff}');
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    meow_common::yaml::run_on_parse_stack(text, |text| {
        let options = serde_saphyr::options! {
            strict_booleans: true,
            reject_unsupported_tags: true,
            ignore_binary_tag_for_string: true,
            budget: serde_saphyr::budget! { max_depth: meow_common::yaml::MAX_DEPTH },
        };
        let value: Value = serde_saphyr::from_str_with_options(text, options)?;
        reject_numeric_short_ids(&value)?;
        if value.is_null() {
            return Ok(json!({}));
        }
        if !value.is_object() {
            bail!("A profile must be a YAML mapping");
        }
        Ok(value)
    })
    .context("Cannot spawn profile parse thread")?
}

fn reject_numeric_short_ids(value: &Value) -> Result<()> {
    match value {
        Value::Object(mapping) => {
            for (key, value) in mapping {
                if key == "short-id"
                    && (value.is_number()
                        || value
                            .as_array()
                            .is_some_and(|items| items.iter().any(Value::is_number)))
                {
                    bail!("Unquoted numeric REALITY short-id cannot be preserved by this parser; quote the original short-id literal in the profile");
                }
                reject_numeric_short_ids(value)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                reject_numeric_short_ids(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}
