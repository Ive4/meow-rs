# Spec: Automatic Route Switching Upgrade (`url-test`/`fallback` Resilience, `type: auto` Group, and `proxies:` Wildcards)

Status: Implemented
Scope: `meow-common`, `meow-proxy`, `meow-config`, `meow-api`

---

## 1. Background & Motivation

Current automatic switching in `meow-rs` (`UrlTestGroup` and `FallbackGroup`) inherits mihomo's classic design and suffers from three interconnected pain points in real-world usage:

1. **Slow failover when a node dies or blackholes**
   - `DialFailureTracker` (`crates/meow-proxy/src/group/mod.rs`) uses a group-wide counter with a fixed 5s window (`DIAL_FAILURE_THRESHOLD = 5`, `DIAL_FAILURE_WINDOW = 5s`). Because a single dial timeout consumes the 5s budget, **serial timeout failures land >5s apart and continuously reset the streak**, leaving a blackholed node selected until the next periodic probe sweep (default 300s).
   - Post-connect "zombie / half-dead" failures (TCP connects, but TLS handshake stalls, or peer closes immediately before replying) are not observed for ordinary groups.
   - Failed dials on `UrlTestGroup` / `FallbackGroup` immediately surface an error to the client instead of failing over to the next healthy member.
2. **Flapping / unnecessary switching**
   - `UrlTestGroup::pick_for_dial` compares only instantaneous `last_delay()` against a static `tolerance`. A single probe jitter spike can trigger a switch, disrupting long-lived workflows or triggering target-site IP risk controls.
3. **Low probe latency ≠ good real-world experience**
   - A single `generate_204` RTT probe cannot detect packet loss, jitter, slow real-world TTFB, or peak-hour bandwidth throttling.

Trying to tune a single threshold to fix all three creates a triangle trade-off: making switching more sensitive fixes (1) but worsens (2); raising tolerance fixes (2) but worsens (1).

### Core Design Principle: Decouple Fast-Fail from Slow-Promote

We solve the trade-off with a **dual-track** design:

- **Fast Path (Fault Eviction & Dial Resilience)**: React in sub-second to seconds when a node actually fails or stalls, and hide transient dial failures from the user via `Dial Failover` and `Hedged Dial`.
- **Slow Path (Quality Promotion)**: Switch away from a *healthy* incumbent only when a candidate is demonstrably better across smoothed multi-dimensional metrics, confirmed over consecutive evaluations, and outside a minimum-stay cooldown.

To preserve mihomo compatibility while unlocking the full design, we deliver **both**:
1. **Track 1 (Compatible Upgrades)**: Upgrade existing `url-test` and `fallback` groups with per-member sliding-window circuit breaking and dial failover without breaking mihomo selection semantics.
2. **Track 2 (New `type: auto` Group)**: Introduce `AdapterType::Auto` (`type: auto`) with passive traffic observation, multi-dimensional `EffectiveCost` scoring, strong anti-flapping hysteresis, and staggered hedged dialing.
3. **Ergonomic Member Selection**: Add glob wildcard matching (`*`, `?`) directly inside `proxy-groups[].proxies` for all group types.

---

## 2. Architecture Overview

```mermaid
flowchart LR
    A["Real Traffic + Periodic Probes"] --> B["Member Quality State\n(EWMA RTT / Jitter / TTFB / FailRate / Throughput)"]
    B --> C{"Incumbent Healthy?"}
    C -- "Circuit Open (Fast Path)" --> D["Immediate Switch (0 Cooldown)\n+ Exponential Backoff"]
    C -- "Healthy (Slow Path)" --> E{"Candidate Clearly Better?\n(Dual Hysteresis + Streak + Min-Stay)"}
    E -- "Yes" --> F["Promote New Incumbent\n(Keep Existing Connections)"]
    E -- "No" --> G["Keep Incumbent"]
    D --> H["Dial Resilience Layer\n(Dial Failover + Hedged Dial)"]
    F --> H
    G --> H
```

---

## 3. Feature 1: Wildcard Matching in `proxy-groups[].proxies`

### 3.1 Motivation

Configuring tiered or regional groups today requires combining `include-all` / `include-all-proxies` with regex `filter:` / `exclude-filter:`, which cannot express explicit ordering across tiers (especially important for `fallback` and `auto`). Allowing glob patterns directly in `proxies:` makes configs concise and order-preserving:

```yaml
proxy-groups:
  - name: Auto-HK-SG
    type: auto
    proxies:
      - "HK-IEPL-*"   # Tier 1
      - "HK-*"        # Tier 2 (deduplicated against Tier 1)
      - "SG-*"        # Tier 3
      - DIRECT        # Explicit literal fallback
```

### 3.2 Matching & Resolution Rules

1. **Syntax**: Standard glob wildcards:
   - `*` matches 0 or more Unicode scalar values.
   - `?` matches any single Unicode scalar value.
   - Literal characters match case-sensitively by default.
2. **Literal-First Precedence (Backward Compatibility)**:
   - Subscription node names frequently contain `*` or `?` (e.g., `🇭🇰 香港 *2.0x`).
   - For every entry in `group.proxies`, **first check for an exact literal match** in the resolved proxy/group registry.
   - Only if **no exact literal match exists** and the entry contains `*` or `?` is it treated as a wildcard pattern.
3. **Order Preservation & Deduplication**:
   - Entries in `group.proxies` are expanded in declared order.
   - Static matches within a single wildcard entry preserve their declared order from top-level `proxies:` (not alphabetical re-sorting), keeping config order predictable.
   - Already-added members (by proxy name) are deduplicated so overlapping patterns like `["HK-IEPL-*", "HK-*"]` never insert duplicates.
4. **Matching Scope & Cycle Safety**:
   - Wildcard entries match **leaf proxies only** by default.
   - Built-in virtual/control adapters (`DIRECT`, `REJECT`, `REJECT-DROP`, `PASS`, `PASS-RULE`, `COMPATIBLE`, `GLOBAL`) and the group's own name are **excluded** from wildcard expansion (they must be named literally).
   - Nesting other proxy groups still uses literal group names, preventing accidental cycles; `reject_declared_group_cycles` remains the final safety net.
5. **Interaction with `exclude-filter` and `exclude-type`**:
   - Members expanded via wildcards are filtered through the group's `exclude-filter` and `exclude-type` if configured.
   - Explicit literal entries in `proxies:` keep their existing behavior (not dropped by `exclude-filter`).
6. **Dynamic `proxy-providers` Support**:
   - Static `proxies:` matches are materialized into `static_proxies` at config build time.
   - When the group also references providers (`use:`, `include-all`, or `include-all-providers`), wildcard patterns from `proxies:` are attached to derived filtered provider views so provider refreshes dynamically add/remove matching nodes without restarting.
   - When a group has `use:` and wildcard entries in `proxies:`, the wildcard acts as an additive match list over those provider slots (preserving pattern order across slots where practical, deduplicated against static picks).
7. **Zero-Match & Validation Behavior**:
   - A single wildcard pattern matching 0 nodes emits a `tracing::warn!` (and validation warning under `-t`) rather than aborting config load.
   - If the entire group ends up with 0 members after expansion and provider attachment, existing empty-group validation / `empty-fallback` rules apply unchanged.

---

## 4. Feature 2: Shared Resilience & Quality Primitives

Introduce `crates/meow-proxy/src/group/quality.rs` (sharing state types with `lb_health.rs` where appropriate) to provide four composable building blocks.

### 4.1 Per-Member Sliding-Window Circuit Breaker (`MemberCircuitBreaker`)

Replaces the shared `DialFailureTracker` for automatic groups. Each member is tracked independently by member identity (`SmolStr` name / `MemberKey`).

#### States
- **`Healthy`**: Eligible for normal selection.
- **`Open { until: Instant, backoff_step: u8 }`**: Evicted from selection until `until`.
- **`HalfOpen`**: Cooldown expired; eligible for background probe or single trial traffic. Requires `recovery_threshold` (default `2`) consecutive successes to return to `Healthy`; any failure immediately returns to `Open` with incremented `backoff_step`.

#### Sliding-Window Failure Escalation (Default 30s Window)
Failures are classified and weighted inside a 30s sliding window (implemented as a compact ring buffer or timestamped bucket, no unbounded allocation):

| Failure Class | Trigger Condition | Action / Threshold |
| :--- | :--- | :--- |
| **Exempt** | `err.is_capability_error()`, `err.is_local_resource_error()`, or `Direct`/`Reject`/`Pass` member | Ignored (never trips breaker) |
| **Hard Refused** | `ConnectionRefused` / immediate fatal handshake reject | Trip `Open` immediately (or 2nd within window) |
| **Dial Timeout** | Dial exceeds per-attempt timeout | Trip `Open` on **2 failures within 30s** (fixes serial timeout blind spot) |
| **Dial Error (Other)** | Reset, unreachable, protocol error | Trip `Open` on **3 failures within 30s** |
| **Zombie / Soft Fault** *(opt-in for `url-test`, default on for `auto`)* | `EarlyClose` (`CLOSED_BEFORE_REPLY`) or `TtfbStall` (>5s) | Trip `Open` on **3 soft faults within 30s** |

#### Exponential Backoff Cooldown
- `backoff_step = 0` → `15s`
- `backoff_step = 1` → `30s`
- `backoff_step = 2` → `60s`
- `backoff_step >= 3` → `120s` (cap)
- Reaching `Healthy` after `recovery_threshold` consecutive successes resets `backoff_step = 0`.
- **All-Open Fallback**: If *every* member in a group is `Open`, selection degrades gracefully by picking the member whose `until` is earliest (or lowest recent failure score) so traffic is never permanently blackholed during brief local network blips.

### 4.2 Lightweight Passive Traffic Observer (`ObservedConn`)

Wraps `Box<dyn ProxyConn>` (similar to `watch_front_hop` in `group/mod.rs`) with **zero locks on the steady-state data path**:

- **State machine inside the wrapper**:
  1. `Fresh`: Created on dial success.
  2. `AwaitingFirstByte { first_write_at: Instant }`: Set on first `poll_write` that writes >0 bytes.
  3. `Established { started_at: Instant, bytes_tx: u64, bytes_rx: u64 }`: Set on first `poll_read` that reads >0 bytes.
- **Signals emitted (at most twice per connection: on first byte / early close, and on `Drop`)**:
  - **TTFB**: `now - first_write_at` when transitioning `AwaitingFirstByte → Established`.
    - If `TTFB > ttfb_stall_threshold` (default `5000ms`), also records a `TtfbStall` soft fault.
  - **EarlyClose**: If dropped or EOF (`0` bytes read) / read error while in `AwaitingFirstByte`, records an `EarlyClose` soft fault.
  - **Throughput Sample**: On `Drop` while `Established`, if `bytes_rx + bytes_tx >= 256 KiB` and `elapsed >= 200ms`, computes `bytes_per_sec` and updates the member's throughput EWMA.

### 4.3 Multi-Dimensional Quality Scorer (`EffectiveCost`)

Each member maintains compact atomic/locked stats:
- `rtt_ewma_ms`: EWMA of probe RTTs (`α = 0.30`).
- `rtt_jitter_ms`: EWMA of `|sample - rtt_ewma_ms|` (`α = 0.25`).
- `ttfb_ewma_ms`: EWMA of passive connection TTFB (`α = 0.25`).
- `fail_rate`: Sliding 30s `(failures / total_attempts)` in `[0.0, 1.0]`.
- `throughput_bps_ewma`: EWMA of large-flow effective throughput (`Option<f64>`).

All metrics fold into a single interpretable **Effective Cost (in ms, lower is better)**:

```text
EffectiveCost =
    rtt_ewma_ms
  + 1.5 * rtt_jitter_ms
  + 0.5 * max(0.0, ttfb_ewma_ms - 2.0 * rtt_ewma_ms)
  + fail_rate * 1000.0
  + slow_throughput_penalty
```

Where `slow_throughput_penalty` is:
- `0.0` if no large-flow sample exists yet or `throughput_bps_ewma >= slow_threshold` (default `200 KiB/s`),
- Linearly scaled up to `+200ms` as throughput drops toward `0` (e.g., `200.0 * (1.0 - throughput / slow_threshold)`).

Unprobed members with no traffic history receive a neutral unknown cost (`u32::MAX`) so probed/healthy members are preferred over unverified ones.

### 4.4 Dial Resilience Layer (`FailoverDialer` & `HedgedDial`)

Executes TCP dials against an ordered candidate list `[primary, backup_1, backup_2, ...]` (bounded to `max_dial_attempts`, default `3`):

1. **Sequential Dial Failover** (enabled for `url-test`, `fallback`, and `auto`):
   - Attempts `primary.dial_tcp(metadata)`.
   - On retryable failure (not `is_capability_error()`, not `is_local_resource_error()`), records failure on `primary`'s circuit breaker and immediately tries `backup_1` (within a total dial budget).
   - If the user has an explicit `fixed` pin that is alive, failover only triggers if the pinned member itself fails to dial (or respects pin semantics per group).
2. **Staggered / Hedged Dialing** (enabled by default in `auto`, opt-in in `url-test`/`fallback`):
   - Starts `primary.dial_tcp(metadata)` immediately.
   - Computes `hedge_delay`:
     - If `hedge_delay_ms` is explicitly configured, use it.
     - Otherwise dynamically compute `clamp(2 * primary_rtt_ewma_ms, 250ms, 800ms)` (fallback `400ms` if unprobed).
   - If `primary` has not completed by `hedge_delay` and a healthy `backup_1` exists, spawns `backup_1.dial_tcp(metadata)` concurrently via `tokio::select!`.
   - Whichever finishes first wins and is returned immediately; the losing future is dropped/cancelled cleanly.
   - If `backup_1` wins while `primary` was still pending, `primary` receives a mild latency/slow-dial signal (not an immediate hard trip, preventing false evictions on brief spikes).
   - **Bounds**: At most 2 concurrent in-flight dials per request (never fans out across the whole group).
   - **UDP**: Hedged dialing applies to TCP only; UDP continues using `udp_pick_with_lease` with sequential dial failover on association setup failure.

---

## 5. Feature 3: Track 1 — Compatible Upgrades to `url-test` and `fallback`

Goal: Fix Pain Point #1 immediately for all existing configs with zero breaking changes.

1. **Circuit Breaker Integration**:
   - Replace `DialFailureTracker` in `UrlTestGroup` (`crates/meow-proxy/src/group/urltest.rs`) and `FallbackGroup` (`crates/meow-proxy/src/group/fallback.rs`) with `MemberCircuitBreaker`.
   - When a member's breaker transitions to `Open`, `pick_for_dial` / `first_alive` skips it immediately (in addition to `proxy.alive()`).
   - Periodic health-check sweeps (`HealthCheckSupervisor`) feed probe outcomes into the breaker so recovered members transition cleanly `Open → HalfOpen → Healthy`.
2. **Dial Failover**:
   - `dial_tcp` tries up to `2` candidates (primary + next best healthy member) when `dial-failover` is enabled (default `true`; can be set `false` for strict legacy behavior).
   - Front-hop `ChainHealth` tracking remains intact: failover respects `front_hop_pick` exclusions.
3. **Preserved Selection Semantics**:
   - `UrlTestGroup` keeps `last_delay()` + `tolerance` ranking by default so existing mihomo compatibility tests pass without surprises.
   - `FallbackGroup` keeps strict declared-order selection of the first healthy member.

---

## 6. Feature 4: Track 2 — New `type: auto` Proxy Group (`AutoGroup`)

### 6.1 Type & Registration

- **`meow-common`**: Add `AdapterType::Auto` (`Display` → `"Auto"`).
- **`meow-config`**:
  - Recognize `type: auto` in `RawProxyGroup`.
  - Include `"auto"` in `RawProxyGroup::checks_members()` so `HealthCheckSupervisor` automatically schedules periodic probes (respecting `url`, `interval`, `timeout`, `lazy`, `expected-status`).
  - Support `proxies:` (with wildcards), `use:`, `include-all`, `include-all-proxies`, `include-all-providers`, `filter`, `exclude-filter`, `exclude-type`, `hidden`, `icon`, and pin persistence via `SelectorWriter`.
- **`meow-proxy`**: Implement `AutoGroup` in `crates/meow-proxy/src/group/auto.rs`.

### 6.2 Selection & Switching State Machine

`AutoGroup` maintains `incumbent: RwLock<IncumbentState>`:
- `current: Option<SmolStr>`
- `switched_at: Option<Instant>`
- `challenger: Option<(SmolStr, u32)>` (candidate name + consecutive win streak)

#### Fast Path (Incumbent Unhealthy)
Triggered immediately when `current` is `None`, removed by provider refresh, `!alive()`, or its circuit breaker is `Open`:
1. Select the healthy member with the lowest `EffectiveCost`.
2. Update `current` immediately (**0 cooldown, 0 streak required**).
3. Reset `challenger = None`, set `switched_at = Some(now)`.

#### Slow Path (Incumbent Healthy — Anti-Flapping Promotion)
Evaluated on periodic probe completion (and lazily on dial if stale, bounded to avoid lock contention):
1. Compute `current_cost` and `best_cost` among all `Healthy` members.
2. **Dual Hysteresis Check**:
   ```text
   required_margin = max(tolerance_ms as f64, current_cost * relative_margin)
   // Balanced default: tolerance_ms = 120, relative_margin = 0.30 (30%)
   ```
   Candidate beats incumbent only if `best_cost + required_margin < current_cost`.
3. **Cooldown Check**:
   If `switched_at.elapsed() < min_stay` (Balanced default `180s`), do not promote (keep incumbent).
4. **Consecutive Streak Check**:
   - If the same candidate wins, increment `challenger.streak`.
   - Promote only when `streak >= promotion_streak` (Balanced default `3`).
   - If incumbent holds or a different candidate takes the lead, reset `challenger`.
5. **Existing Connections**:
   - Never forcibly closed on Slow Path promotion. Existing TCP/UDP sessions continue on their original proxy until they close naturally.

### 6.3 YAML Configuration Schema

All advanced fields are optional with sensible defaults; `PUT /configs` round-trips every field cleanly.

Top-level or per-group `switch-strategy` selects a built-in strategy preset (`balanced` [default], `conservative`, `sensitive`, `classic`), while individual keys on a group still override preset defaults:
- `balanced` (default): circuit-breaking & sequential `dial-failover` enabled (`max_attempts = 2`), `hedge-dial: false`, `tolerance: 120`, `relative-margin: 0.30`, `min-stay: 180`, `promotion-streak: 3`, `slow-throughput-kbps: 100`, `QualityPolicy` (`window: 45s`, `refused_threshold: 2`, `timeout_threshold: 3`, `ttfb_stall_threshold: 10s`, `base_backoff: 20s`).
- `conservative`: high stability (`hedge-dial: false`, `tolerance: 200`, `relative-margin: 0.40`, `min-stay: 300`, `promotion-streak: 4`, `slow-throughput-kbps: 0`, `window: 60s`, `refused_threshold: 2`, `timeout_threshold: 4`, `ttfb_stall_threshold: 15s`, `base_backoff: 30s`).
- `sensitive`: fast switching & hedged dialing (`hedge-dial: true`, `max_attempts = 3`, `tolerance: 50`, `relative-margin: 0.20`, `min-stay: 60`, `promotion-streak: 2`, `slow-throughput-kbps: 200`, `window: 30s`, `refused_threshold: 1`, `timeout_threshold: 2`, `ttfb_stall_threshold: 5s`, `base_backoff: 15s`).
- `classic`: legacy mihomo-style passive health checks (`circuit_breaker: false`, `dial-failover: false`, `hedge-dial: false`, `max_attempts: 1`, `url-test` default `tolerance: 150`).

```yaml
switch-strategy: balanced      # optional global default: balanced | conservative | sensitive | classic

proxy-groups:
  - name: Auto-Best
    type: auto
    switch-strategy: balanced  # optional per-group override
    proxies:
      - "HK-*"
      - "SG-*"
      - "JP-*"
    url: https://www.gstatic.com/generate_204
    interval: 180              # default: 180s
    timeout: 5000              # default: 5000ms
    lazy: true                 # default: true
    tolerance: 120             # absolute hysteresis floor in ms (Balanced default: 120)
    relative-margin: 0.30      # relative hysteresis margin 0.0..=2.0 (Balanced default: 0.30)
    min-stay: 180              # cooldown seconds after proactive switch (Balanced default: 180)
    promotion-streak: 3        # consecutive wins required to promote (Balanced default: 3)
    dial-failover: true        # sequential failover on dial error (Balanced default: true)
    hedge-dial: false          # staggered concurrent dial on slow primary (Balanced default: false)
    hedge-delay-ms: 400        # optional fixed override when hedge-dial is true; omit for dynamic 2*RTT [250..800ms]
    slow-throughput-kbps: 100  # optional throughput penalty threshold (Balanced default: 100 KiB/s)
```

Optional overrides on `url-test` / `fallback`:
- `switch-strategy` (`balanced` | `conservative` | `sensitive` | `classic`)
- `dial-failover` (default `true`, `false` under `classic`)
- `hedge-dial` (default `false`, `true` under `sensitive`)
- `hedge-delay-ms` (optional)

### 6.4 REST API Observability (`meow-api`)

`GET /proxies` and `GET /proxies/{name}` continue returning standard fields (`name`, `type: "Auto"`, `now`, `all`, `alive`, `history`, `hidden`, `icon`) for full dashboard compatibility (Clash/MetaCubeXD/FlClash).

Additional optional diagnostic metadata (exposed under a structured field or `/proxies/{name}` detail so existing clients ignore unknown keys cleanly):
- Per-member `circuit_state` (`healthy` / `open` / `half_open`)
- Per-member `effective_cost_ms`, `rtt_ewma_ms`, `jitter_ms`, `ttfb_ewma_ms`, `fail_rate`
- Group `last_switch_reason` (`initial` / `circuit_open` / `promoted` / `pinned`) and `last_switch_at`

---

## 7. Phased Implementation & Verification Plan

### Phase 1: Wildcards + Circuit Breaker + Track 1 (`url-test` / `fallback`)
- **Files**:
  - `crates/meow-config/src/lib.rs`, `crates/meow-config/src/raw.rs`, `crates/meow-config/src/validation.rs` (wildcard matcher + literal-first + provider derivation + config fields)
  - `crates/meow-proxy/src/group/quality.rs` (`MemberCircuitBreaker`, `FailoverDialer`)
  - `crates/meow-proxy/src/group/urltest.rs`, `crates/meow-proxy/src/group/fallback.rs`, `crates/meow-proxy/src/group/mod.rs`
- **Tests**:
  - Wildcard unit tests: literal-first precedence (`HK *2.0x`), `*` and `?`, deduplication & tier order, virtual adapter exclusion, `exclude-filter` interaction, zero-match warning, provider refresh updates.
  - Circuit breaker unit tests: serial 5s dial timeouts trip `Open` on 2nd failure (regression test for old 5s window bug), `ConnectionRefused` immediate trip, capability/local-resource error exemption, exponential backoff `15s→30s→60s→120s`, `HalfOpen` recovery requiring 2 successes, all-open graceful fallback.
  - Dial failover tests: primary dial fails → backup succeeds transparently; existing `dial_timeout_tests.rs` and `front_hop_tests.rs` remain green.

### Phase 2: Passive Observer + `EffectiveCost` + `HedgedDial` + `AutoGroup`
- **Files**:
  - `crates/meow-common/src/adapter_type.rs` (`AdapterType::Auto`)
  - `crates/meow-proxy/src/group/quality.rs` (`ObservedConn`, `EffectiveCost`, `HedgedDial`)
  - `crates/meow-proxy/src/group/auto.rs` (`AutoGroup`)
  - `crates/meow-config/src/lib.rs`, `crates/meow-config/src/raw.rs` (`type: auto` parsing & `checks_members()`)
- **Tests**:
  - `ObservedConn` tests: TTFB recording, `EarlyClose` (`CLOSED_BEFORE_REPLY`) detection, `TtfbStall` detection, large-flow (`>256KB`) throughput sampling vs small-flow ignore.
  - `EffectiveCost` tests: low-RTT high-jitter/high-loss/throttled node loses to stable slightly-higher-RTT node.
  - `AutoGroup` tests: fast-path 0-cooldown switch on circuit open; slow-path blocked by dual hysteresis, blocked by `min-stay` cooldown, blocked until `promotion_streak` met; hedged dial wins on blackholed primary and cancels loser; pin persistence (`force_set` / unfix).

### Phase 3: REST API Observability & End-to-End Verification
- **Files**:
  - `crates/meow-api/src/` (expose `Auto` group status & optional quality diagnostics)
  - `docs/specs/group-auto-switching.md` (update implementation status)
- **Verification**:
  - `cargo test --lib`
  - `cargo clippy --all-targets`
  - Manual smoke test with a mixed config (1 healthy node, 1 blackholed node, 1 throttled node) verifying sub-second failover and zero flapping.
