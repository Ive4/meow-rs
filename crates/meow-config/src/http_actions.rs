use anyhow::{bail, Context, Result};
use http::{HeaderValue, StatusCode};
use meow_common::http_action::HttpActionRule;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;

use crate::raw::{RawConfig, RawHttpAction};

/// Bodies are kept in the published table so requests never read the disk.
/// Limit the full table to keep a config reload's memory usage bounded.
const MAX_LOCAL_BODY_BYTES: u64 = 128 * 1024 * 1024;
const BODY_LIMIT_ERROR: &str = "Map Local response bodies exceed 128 MiB in total";

/// Compile configuration once, before publishing the actions to listeners.
/// File-backed responses are read off the async executor.
pub async fn resolve_http_actions(raw: &RawConfig) -> Result<Arc<[HttpActionRule]>> {
    let Some(rules) = raw.http_actions.clone().filter(|rules| !rules.is_empty()) else {
        return Ok(Arc::default());
    };
    crate::spawn_blocking_with_current_dispatcher(move || {
        let mut body_budget = MAX_LOCAL_BODY_BYTES;
        rules
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                compile(rule, &mut body_budget)
                    .with_context(|| format!("http-actions entry {}", index + 1))
            })
            .collect::<Result<Vec<_>>>()
            .map(Into::into)
    })
    .await
    .context("HTTP actions preparation task failed")?
}

fn compile(raw: RawHttpAction, body_budget: &mut u64) -> Result<HttpActionRule> {
    let pattern = match &raw {
        RawHttpAction::Redirect { pattern, .. } | RawHttpAction::MapLocal { pattern, .. } => {
            pattern
        }
    };
    if pattern.is_empty() {
        bail!("match must be a nonempty URL pattern");
    }
    let matcher = regex::Regex::new(pattern).context("invalid match pattern")?;
    let (response_head, response_body) = match raw {
        RawHttpAction::Redirect {
            status, location, ..
        } => (redirect_head(status.unwrap_or(302), &location)?, Vec::new()),
        RawHttpAction::MapLocal {
            status,
            content_type,
            file,
            body,
            ..
        } => local_response(
            status.unwrap_or(200),
            content_type.as_deref(),
            file,
            body,
            body_budget,
        )?,
    };
    Ok(HttpActionRule {
        matcher,
        response_head,
        response_body,
    })
}

fn redirect_head(status: u16, location: &str) -> Result<Vec<u8>> {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        bail!("redirect status must be 301, 302, 303, 307 or 308");
    }
    let status = StatusCode::from_u16(status)?;
    if !location.bytes().all(|byte| byte.is_ascii_graphic()) {
        bail!("redirect location contains whitespace or non-ASCII bytes");
    }
    let location = url::Url::parse(location).context("invalid redirect location")?;
    if !matches!(location.scheme(), "http" | "https") || location.host().is_none() {
        bail!("redirect location must be an absolute HTTP or HTTPS URL");
    }
    Ok(format!(
        "HTTP/1.1 {} {}\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or_default()
    )
    .into_bytes())
}

fn local_response(
    code: u16,
    content_type: Option<&str>,
    file: Option<String>,
    inline: Option<String>,
    body_budget: &mut u64,
) -> Result<(Vec<u8>, Vec<u8>)> {
    if !(200..=599).contains(&code) {
        bail!("Map Local status must be between 200 and 599");
    }
    let status = StatusCode::from_u16(code)?;
    let (body, default_content_type) = match (file, inline) {
        (Some(file), None) => (
            read_response_file(&file, *body_budget)?,
            "application/octet-stream",
        ),
        (None, Some(body)) => (body.into_bytes(), "text/plain; charset=utf-8"),
        _ => bail!("Map Local requires exactly one of file or body"),
    };
    if body.len() as u64 > *body_budget {
        bail!(BODY_LIMIT_ERROR);
    }
    *body_budget -= body.len() as u64;
    if matches!(code, 204 | 205 | 304) && !body.is_empty() {
        bail!("Map Local status {code} requires an empty body");
    }

    let content_type = content_type.unwrap_or(default_content_type);
    let content_type =
        HeaderValue::from_str(content_type).context("invalid Map Local content-type")?;
    let content_type = content_type
        .to_str()
        .context("invalid Map Local content-type")?;
    if content_type.trim().is_empty() {
        bail!("Map Local content-type must be nonempty");
    }
    let mut head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: {content_type}\r\nConnection: close\r\n",
        status.canonical_reason().unwrap_or_default()
    );
    if !matches!(code, 204 | 304) {
        write!(head, "Content-Length: {}\r\n", body.len())?;
    }
    head.push_str("\r\n");
    Ok((head.into_bytes(), body))
}

fn read_response_file(requested: &str, limit: u64) -> Result<Vec<u8>> {
    let path = crate::safe_path::resolve_map_local_file(Path::new(requested))
        .map_err(anyhow::Error::msg)?;
    let metadata = std::fs::metadata(&path).context("cannot read Map Local response file")?;
    if !metadata.is_file() {
        bail!("Map Local response must be a regular file");
    }
    crate::provider_file::read_bounded(&path, limit, BODY_LIMIT_ERROR)
        .context("cannot read Map Local response file")
}
