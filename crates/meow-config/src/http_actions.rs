use anyhow::{bail, Context, Result};
use meow_common::http_action::HttpActionRule;
use std::sync::Arc;

use crate::raw::{RawConfig, RawHttpAction};

/// Compile configuration once, before publishing the actions to listeners.
pub fn resolve_http_actions(raw: &RawConfig) -> Result<Arc<[HttpActionRule]>> {
    raw.http_actions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            compile(rule).with_context(|| format!("http-actions entry {}", index + 1))
        })
        .collect::<Result<Vec<_>>>()
        .map(Into::into)
}

fn compile(raw: &RawHttpAction) -> Result<HttpActionRule> {
    match raw {
        RawHttpAction::Redirect {
            pattern,
            status,
            location,
        } => {
            if pattern.is_empty() {
                bail!("match must be a nonempty URL pattern");
            }
            let matcher = regex::Regex::new(pattern).context("invalid match pattern")?;
            let status = status.unwrap_or(302);
            let reason = match status {
                301 => "Moved Permanently",
                302 => "Found",
                303 => "See Other",
                307 => "Temporary Redirect",
                308 => "Permanent Redirect",
                _ => bail!("redirect status must be 301, 302, 303, 307 or 308"),
            };
            if !location.bytes().all(|byte| byte.is_ascii_graphic()) {
                bail!("redirect location contains whitespace or non-ASCII bytes");
            }
            let location = url::Url::parse(location).context("invalid redirect location")?;
            if !matches!(location.scheme(), "http" | "https") || location.host().is_none() {
                bail!("redirect location must be an absolute HTTP or HTTPS URL");
            }
            let response_head = format!(
                "HTTP/1.1 {status} {reason}\r\nLocation: {location}\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes();
            Ok(HttpActionRule {
                matcher,
                response_head,
            })
        }
    }
}
