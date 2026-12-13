use super::*;

// ── Delay probe endpoints ────────────────────────────────────────────
//
// Matches upstream mihomo `hub/route/proxies.go::getProxyDelay` and
// `hub/route/groups.go::getGroupDelay`. Error bodies are byte-exact copies
// of upstream's `ErrBadRequest` / `ErrNotFound` / `ErrRequestTimeout` /
// `newError("An error occurred in the delay test")`.

#[derive(Deserialize)]
pub(super) struct DelayParams {
    pub(super) url: Option<String>,
    pub(super) timeout: Option<String>,
    pub(super) expected: Option<String>,
}

#[derive(Serialize)]
pub(super) struct DelayResp {
    pub(super) delay: u16,
}

/// `{"message": "..."}` body matching upstream's error render.
pub(crate) fn msg_err(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "message": message }))).into_response()
}

/// Validate `url` and `timeout`. Returns `timeout` as `Duration` on success,
/// or the `400 Body invalid` response on any validation failure — matching
/// upstream's single "ErrBadRequest" shape for all parse errors.
pub(super) fn parse_delay_params(params: &DelayParams) -> Result<Duration, Box<Response>> {
    // upstream: hub/route/proxies.go::getProxyDelay — url is not strictly
    // validated upstream, but an empty host would panic our prober.
    let url = params.url.as_deref().unwrap_or("").trim();
    if url.is_empty() {
        return Err(Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")));
    }

    // upstream parses `timeout` as int16 and treats parse failure as
    // ErrBadRequest. We reject 0 as well (a zero-budget probe is never useful).
    let timeout_str = params
        .timeout
        .as_deref()
        .ok_or_else(|| Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")))?;
    let timeout_ms: u16 = timeout_str
        .trim()
        .parse()
        .map_err(|_| Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")))?;
    if timeout_ms == 0 {
        return Err(Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")));
    }
    Ok(Duration::from_millis(timeout_ms as u64))
}

/// Probe a single adapter and record the result into its health handle.
/// On success records the measured delay; on any failure records `0` so
/// the proxy's `last_delay` tracks the most recent outcome.
pub(super) async fn probe_and_record(
    proxy: &Arc<dyn meow_common::Proxy>,
    url: &str,
    expected: Option<&str>,
    timeout: Duration,
) -> Result<u16, meow_proxy::health::UrlTestError> {
    meow_proxy::health::probe_and_record(proxy, url, expected, timeout).await
}

pub(super) async fn get_proxy_delay(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(params): Query<DelayParams>,
) -> Response {
    let timeout = match parse_delay_params(&params) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    let url = params.url.as_deref().unwrap_or("").to_string();
    let expected = params.expected.clone();

    let route = state.tunnel.route_snapshot();
    // upstream: hub/route/proxies.go::getProxyDelay — findProxyByName
    // middleware; provider members also resolve here (see `find_proxy`).
    let Some((proxy, _)) = find_proxy(&state, &route.proxies, &name) else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };
    // `route` stays alive across the probe — it owns this generation's
    // dialer registry, and a mid-probe route swap would fail a chained
    // member closed and report a live node dead (issue #533).

    match probe_and_record(&proxy, &url, expected.as_deref(), timeout).await {
        Ok(delay) => Json(DelayResp { delay }).into_response(),
        // upstream: `render.Status(r, http.StatusGatewayTimeout)` → 504.
        Err(meow_proxy::health::UrlTestError::Timeout) => {
            msg_err(StatusCode::GATEWAY_TIMEOUT, "Timeout")
        }
        // upstream: `newError("An error occurred in the delay test")` → 503.
        Err(meow_proxy::health::UrlTestError::Transport(_)) => msg_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "An error occurred in the delay test",
        ),
    }
}

pub(super) async fn get_group_delay(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(params): Query<DelayParams>,
) -> Response {
    use futures::StreamExt as _;

    let route = state.tunnel.route_snapshot();
    let Some(group) = route.proxies.get(name.as_str()).cloned() else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };
    if let Some(app) = group
        .as_any()
        .and_then(|any| any.downcast_ref::<meow_proxy::AppRouteGroup>())
    {
        let timeout = match parse_delay_params(&params) {
            Ok(t) => t,
            Err(resp) => return *resp,
        };
        let result = app
            .probe_preview(
                params.url.as_deref().unwrap_or_default(),
                params.expected.as_deref(),
                timeout,
            )
            .await;
        return if result.is_empty() {
            msg_err(StatusCode::GATEWAY_TIMEOUT, "Timeout")
        } else {
            Json(result).into_response()
        };
    }
    // upstream: findProxyByName rejects non-groups with 404 for this route.
    // Resolved through the group rather than the proxies map so `use:` /
    // `include-all` provider members — which are not registry keys — are
    // probed and reported too (issue #543 item 1).
    let Some(member_proxies) = group.member_proxies() else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };

    let timeout = match parse_delay_params(&params) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };

    // mihomo clears a URLTest/Fallback user pin before every group-wide
    // health check. Moved after query validation so a malformed request
    // does not silently clear user state.
    if let Some(selection) = group.selection().filter(|s| s.can_unfix()) {
        selection.force_set(None);
    }

    let url = params.url.as_deref().unwrap_or("").to_string();
    let expected = params.expected.clone();

    // The spawned tasks hold their own Arc clones, so the route snapshot
    // only needs to outlive the probe — it owns this generation's dialer
    // registry, and a mid-probe route swap would fail chained members
    // closed and report live nodes dead (issue #533).
    let members: Vec<(String, Arc<dyn meow_common::Proxy>)> = member_proxies
        .into_iter()
        .map(|p| (p.name().to_string(), p))
        .collect();

    // One deadline for the whole batch, as in mihomo: a slow member does
    // not get a budget of its own. The answer maps the members whose probe
    // passed by then to their delay; one that failed or was still probing
    // is left out, and only a batch where none passed is a 504.
    let deadline = tokio::time::Instant::now() + timeout;
    let mut probes = std::pin::pin!(meow_proxy::health::probe_stream_bounded(
        members,
        &url,
        expected.as_deref(),
        timeout,
        meow_proxy::health::GROUP_DELAY_CONCURRENCY,
    ));
    let mut result: BTreeMap<String, u16> = BTreeMap::new();
    while let Ok(Some(probe)) = tokio::time::timeout_at(deadline, probes.next()).await {
        if probe.error.is_none() {
            result.insert(probe.name, probe.delay);
        }
    }
    if result.is_empty() {
        return msg_err(StatusCode::GATEWAY_TIMEOUT, "Timeout");
    }
    Json(result).into_response()
}

fn system_time_rfc3339(ts: std::time::SystemTime) -> Option<String> {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::from(ts).format(&Rfc3339).ok()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupMemberHealthInfo {
    source: String,
    source_label: Option<String>,
    name: String,
    #[serde(rename = "type")]
    proxy_type: String,
    udp: bool,
    status: &'static str,
    consecutive_successes: u32,
    consecutive_failures: u32,
    last_delay_ms: Option<u16>,
    last_error: Option<String>,
    last_checked_at: Option<String>,
    reason: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupFailoverInfo {
    at: Option<String>,
    from_source: String,
    from_name: String,
    to_source: String,
    to_name: String,
    reason: String,
    succeeded: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupHealthResponse {
    group: String,
    strategy: &'static str,
    health_policy_enabled: bool,
    probe_url: String,
    expected_status: String,
    interval_secs: u64,
    timeout_ms: u64,
    lazy: bool,
    matched_count: usize,
    healthy_count: usize,
    probing_count: usize,
    evicted_count: usize,
    group_status: &'static str,
    members: Vec<GroupMemberHealthInfo>,
    last_failover: Option<GroupFailoverInfo>,
}

impl GroupHealthResponse {
    fn from_snapshot(snap: meow_proxy::GroupHealthSnapshot) -> Self {
        Self {
            group: snap.group.to_string(),
            strategy: snap.strategy,
            health_policy_enabled: snap.health_policy_enabled,
            probe_url: snap.probe_url,
            expected_status: snap.expected_status,
            interval_secs: snap.interval_secs,
            timeout_ms: snap.timeout_ms,
            lazy: snap.lazy,
            matched_count: snap.matched_count,
            healthy_count: snap.healthy_count,
            probing_count: snap.probing_count,
            evicted_count: snap.evicted_count,
            group_status: snap.group_status.as_str(),
            members: snap
                .members
                .into_iter()
                .map(|m| GroupMemberHealthInfo {
                    source: m.source.to_string(),
                    source_label: m.source_label.map(|s| s.to_string()),
                    name: m.name.to_string(),
                    proxy_type: m.adapter_type.to_string(),
                    udp: m.udp,
                    status: m.status.as_str(),
                    consecutive_successes: m.consecutive_successes,
                    consecutive_failures: m.consecutive_failures,
                    last_delay_ms: m.last_delay_ms,
                    last_error: m.last_error,
                    last_checked_at: m.last_checked_at.and_then(system_time_rfc3339),
                    reason: m.reason,
                })
                .collect(),
            last_failover: snap.last_failover.map(|f| GroupFailoverInfo {
                at: system_time_rfc3339(f.at),
                from_source: f.from_source.to_string(),
                from_name: f.from_name.to_string(),
                to_source: f.to_source.to_string(),
                to_name: f.to_name.to_string(),
                reason: f.reason,
                succeeded: f.succeeded,
            }),
        }
    }
}

pub(super) async fn get_group_health(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    let route = state.tunnel.route_snapshot();
    let Some(lb) = route.proxies.get(name.as_str()).and_then(|proxy| {
        proxy
            .as_any()
            .and_then(|any| any.downcast_ref::<meow_proxy::LoadBalanceGroup>())
    }) else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };
    Json(GroupHealthResponse::from_snapshot(lb.health_snapshot())).into_response()
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RetestGroupBody {
    source: Option<String>,
    name: Option<String>,
    timeout_ms: Option<u64>,
}

pub(super) async fn retest_group_health(
    State(state): State<Arc<AppState>>,
    Path(group_name): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let req: RetestGroupBody = if body.is_empty() {
        RetestGroupBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return msg_err(StatusCode::BAD_REQUEST, &format!("invalid request: {err}"))
            }
        }
    };

    if let Some(timeout_ms) = req.timeout_ms {
        if timeout_ms == 0 || timeout_ms > meow_common::health_check::MAX_DELAY_TEST_TIMEOUT_MS {
            return msg_err(StatusCode::BAD_REQUEST, "timeoutMs out of range");
        }
    }
    let target = match (req.source.as_deref(), req.name.as_deref()) {
        (None, None) => None,
        (src, Some(member_name)) if !member_name.is_empty() => {
            Some((src.unwrap_or(""), member_name))
        }
        _ => {
            return msg_err(
                StatusCode::BAD_REQUEST,
                "name is required when specifying a target member",
            )
        }
    };

    let route = state.tunnel.route_snapshot();
    let Some(group) = route.proxies.get(group_name.as_str()).cloned() else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };
    let Some(lb) = group
        .as_any()
        .and_then(|any| any.downcast_ref::<meow_proxy::LoadBalanceGroup>())
    else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };
    let timeout = req.timeout_ms.map(Duration::from_millis);
    match lb.manual_retest(target, timeout).await {
        Ok(snapshot) => Json(GroupHealthResponse::from_snapshot(snapshot)).into_response(),
        Err(msg) => msg_err(StatusCode::NOT_FOUND, &msg),
    }
}

#[derive(Deserialize)]
pub(super) struct ChainHealthParams {
    dialer: Option<String>,
}

/// `GET /proxies/{name}/chain-health`: what [`diagnose_chain`] finds for
/// each member of `dialer`.
///
/// [`diagnose_chain`]: meow_proxy::health::diagnose_chain
#[derive(Serialize)]
pub(super) struct ChainHealthResp {
    proxy: String,
    server: String,
    dialer: String,
    members: Vec<ChainHealthMember>,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct ChainHealthMember {
    name: String,
    verdict: &'static str,
    /// Through the chain.
    #[serde(skip_serializing_if = "Option::is_none")]
    delay: Option<u16>,
    /// The member alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    member_delay: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

impl From<meow_proxy::health::MemberDiagnosis> for ChainHealthMember {
    fn from(found: meow_proxy::health::MemberDiagnosis) -> Self {
        use meow_proxy::health::ChainDiagnosis as D;
        let (verdict, delay, member_delay, reason) = match found.diagnosis {
            D::Reached {
                delay,
                member_delay,
            } => ("reached", Some(delay), member_delay, None),
            D::Failed {
                member_delay,
                reason,
            } => ("failed", None, Some(member_delay), Some(reason)),
            D::Inconclusive {
                member_delay,
                reason,
            } => ("inconclusive", None, Some(member_delay), Some(reason)),
            D::Down { reason } => ("down", None, None, Some(reason)),
            D::Skipped { reason } => ("skipped", None, None, Some(reason)),
        };
        Self {
            name: found.name,
            verdict,
            delay,
            member_delay,
            reason,
        }
    }
}

/// Probe proxy `name` as a chained outbound through each member of
/// `dialer`, a group or a single proxy, whether or not `name` sets a
/// `dialer-proxy`. A meow extension: mihomo has no such route. Records
/// nothing, so it is safe to run against the live config.
pub(super) async fn get_chain_health(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(params): Query<DelayParams>,
    Query(ChainHealthParams { dialer }): Query<ChainHealthParams>,
) -> Response {
    use meow_proxy::health::{diagnose_chain, ChainDiagnosisError};

    let timeout = match parse_delay_params(&params) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    let Some(dialer) = dialer.filter(|d| !d.is_empty()) else {
        return msg_err(StatusCode::BAD_REQUEST, "Body invalid");
    };
    let url = params.url.as_deref().unwrap_or("").trim();

    // Held across the probes, as in `get_proxy_delay` (issue #533).
    let route = state.tunnel.route_snapshot();
    let Some((owner, _)) = find_proxy(&state, &route.proxies, &name) else {
        return msg_err(StatusCode::NOT_FOUND, &format!("no proxy named '{name}'"));
    };
    let Some((front, _)) = find_proxy(&state, &route.proxies, &dialer) else {
        return msg_err(
            StatusCode::NOT_FOUND,
            &format!("no proxy or group named '{dialer}'"),
        );
    };
    let members = front
        .member_proxies()
        .unwrap_or_else(|| vec![Arc::clone(&front)]);

    match diagnose_chain(&owner, &members, url, params.expected.as_deref(), timeout).await {
        Ok(found) => Json(ChainHealthResp {
            proxy: name,
            server: owner.addr().to_string(),
            dialer,
            members: found.into_iter().map(ChainHealthMember::from).collect(),
        })
        .into_response(),
        Err(ChainDiagnosisError::Group) => msg_err(
            StatusCode::BAD_REQUEST,
            &format!("'{name}' is a group; name one of its proxies"),
        ),
        Err(ChainDiagnosisError::NoServer) => msg_err(
            StatusCode::BAD_REQUEST,
            &format!("'{name}' has no server to dial through '{dialer}'"),
        ),
        Err(ChainDiagnosisError::Unsupported) => msg_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("'{name}' cannot run over another proxy's stream, so it cannot be chained"),
        ),
    }
}
