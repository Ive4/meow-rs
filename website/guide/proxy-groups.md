# Proxy Groups

A proxy group bundles several proxies behind one name and a selection strategy. Groups
can themselves reference other groups, and rules target a group exactly like a single
proxy. Group names must be unique across groups, `proxies:` entries, and built-ins
(`DIRECT`, `REJECT`, `REJECT-DROP`, `COMPATIBLE`, `PASS`, `PASS-RULE`), and the
group-membership graph must be acyclic — both are hard config errors.

```yaml
proxy-groups:
  - name: Proxy
    type: select
    proxies: [hk-01, jp-01, DIRECT]
```

## Common fields

Every group type accepts these:

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | — | **Required.** Referenced in rules |
| `type` | string | — | **Required.** Group type (below) |
| `proxies` | list | `[]` | Static member proxy/group names; supports glob wildcards (`*`, `?`) when no exact literal name matches (see [Wildcard matching](#wildcard-matching)) |
| `use` | list | `[]` | [Proxy-provider](./providers) names to pull members from |
| `filter` | regex | — | Include only members whose name matches |
| `exclude-filter` | regex | — | Exclude members whose name matches |
| `exclude-type` | string \| list | `[]` | Exclude member proxy types, e.g. `[ss, trojan]` |
| `include-all` | bool | `false` | Include all proxies from all providers |
| `include-all-proxies` | bool | `false` | Include all top-level `proxies:` entries, sorted by name; excludes proxy groups and built-ins |
| `hidden` | bool | `false` | Ask GUIs to leave the group out of their group list; reported as `hidden` in `GET /proxies`. Routing ignores it |
| `icon` | string | `""` | An image URL, path or inline SVG for GUIs to show; reported as `icon` in `GET /proxies`. Routing ignores it |

`filter` / `exclude-filter` are most useful with providers — e.g. keep only nodes whose
name contains a region tag.

### Wildcard matching

Entries in `proxies:` support glob wildcards (`*` for zero or more characters, `?` for a
single character) across all group types:

```yaml
proxy-groups:
  - name: Auto-Tiered
    type: auto
    proxies:
      - "HK-IEPL-*"   # Tier 1
      - "HK-*"        # Tier 2 (deduplicated against Tier 1)
      - "SG-?"        # Single-char match
      - DIRECT        # Explicit literal fallback
```

- **Literal-first precedence:** If a proxy or group with the exact name exists (e.g.
  `HK *2.0x`), it matches literally instead of expanding as a wildcard.
- **Order-preserving & deduplicated:** Members are expanded in pattern order without
  duplicates, making tiered ordering natural in `fallback` and `auto`.
- **Scope:** Wildcards match leaf proxies only — built-ins (`DIRECT`, `REJECT`, `PASS`,
  `COMPATIBLE`, `GLOBAL`), other groups, and the group itself are excluded unless named
  literally.
- **Filters & providers:** Wildcard expansions respect `exclude-filter` / `exclude-type`,
  and when `use:` or `include-all` providers are attached, the same wildcard patterns
  dynamically filter provider nodes on refresh.

## `select` — manual selection

The user picks the active member (via the dashboard or `PUT /proxies/{name}`). The choice
is persisted across restarts. `url`, `chain-url`, `interval`, `lazy`, `tolerance` and
`expected-status` are accepted for config compatibility but ignored (with a
warning): `select` runs no health-check task.

```yaml
- name: Proxy
  type: select
  proxies: [DIRECT, hk-01, jp-01]
  use: [airport]
```

## `url-test` — lowest latency

Periodically probes each member with an HTTP GET and auto-selects the fastest.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `url` | string | `https://www.gstatic.com/generate_204` | Single-hop member health-check URL |
| `chain-url` | string | — | Optional URL for active `[member, proxy]` `dialer-proxy` chain probes; when omitted, defaults to `url` unless `url` targets the chained server's own host/IP, in which case chain probes automatically fall back to `https://www.gstatic.com/generate_204` |
| `interval` | u64 | — | Probe interval in seconds |
| `tolerance` | u16 | `150` | Only switch if the new node is faster by more than this (ms) |
| `lazy` | bool | `false` | Probe only when the group is in use — housekeeping traffic (provider/geodata downloads, DNS-via-proxy exchanges, probes chained through `dialer-proxy`) does not count |
| `expected-status` | string | — | Probe success expression, e.g. `204` |
| `dial-failover` | bool | `false` | Opt-in sliding-window circuit breaker + sequential TCP failover to the next healthy member |
| `hedge-dial` | bool | `false` | Opt-in staggered concurrent TCP dial when the primary stalls |
| `hedge-delay-ms` | u64 | dynamic | Optional fixed stagger delay (ms) before launching the hedged dial |

```yaml
- name: Auto
  type: url-test
  proxies: [hk-01, jp-01, sg-01]
  url: https://www.gstatic.com/generate_204
  interval: 300
  tolerance: 50
```

## `fallback` — first alive

Tries members in order, using the first one that passes its health check. On failure it
moves to the next.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `url` | string | `https://www.gstatic.com/generate_204` | Single-hop member health-check URL |
| `chain-url` | string | — | Optional URL for active `[member, proxy]` `dialer-proxy` chain probes (auto-falls back to `https://www.gstatic.com/generate_204` when `url` targets the chained server itself) |
| `interval` | u64 | — | Probe interval in seconds |
| `lazy` | bool | `false` | Probe only when in use — housekeeping traffic does not count |
| `expected-status` | string | — | Probe success expression, e.g. `204` |
| `dial-failover` | bool | `false` | Opt-in sliding-window circuit breaker + sequential TCP failover to the next healthy member |
| `hedge-dial` | bool | `false` | Opt-in staggered concurrent TCP dial when the primary stalls |
| `hedge-delay-ms` | u64 | dynamic | Optional fixed stagger delay (ms) before launching the hedged dial |

```yaml
- name: Fallback
  type: fallback
  proxies: [primary, secondary, tertiary]
  url: https://www.gstatic.com/generate_204
  interval: 300
```

## `auto` — resilient quality-based selection

Decouples **fast fault eviction** from **anti-flapping quality promotion**:

- **Fast path (0 cooldown):** Per-member 30s sliding-window circuit breaker trips on
  connection refusal, 2 timeouts (including serial timeouts), or 3 passive soft faults
  (`CLOSED_BEFORE_REPLY` / TTFB stall > 5s), switching immediately with exponential backoff
  (`15s → 30s → 60s → 120s`) and `HalfOpen` recovery (2 consecutive successes).
- **Dial resilience:** Sequential `dial-failover` plus staggered concurrent `hedge-dial`
  (launches a backup dial if the primary does not connect within
  `clamp(2 * rtt_ewma, 250ms, 800ms)`).
- **Slow path (anti-flapping):** Ranks healthy members by a multi-dimensional
  `EffectiveCost` combining EWMA RTT, jitter, passive TTFB, 30s failure rate, and large-flow
  (> 256 KiB) throughput penalty. Promotes a challenger only when it beats the incumbent by
  at least `max(tolerance, 20%)`, for `promotion-streak` consecutive sweeps, after
  `min-stay` cooldown. Existing connections are never disrupted on promotion.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `url` | string | `https://www.gstatic.com/generate_204` | Health-check URL |
| `interval` | u64 | `180` | Probe interval in seconds (`0` disables periodic sweeps) |
| `timeout` | u64 | `5000` | Probe timeout in ms |
| `tolerance` | u16 | `50` | Absolute hysteresis floor in ms (paired with 20% relative margin) |
| `min-stay` | u64 | `60` | Minimum cooldown seconds after a proactive switch |
| `promotion-streak` | u32 | `2` | Consecutive winning sweeps required to promote a challenger |
| `dial-failover` | bool | `true` | Automatically try the next healthy member on retryable TCP dial error |
| `hedge-dial` | bool | `true` | Race a backup dial concurrently if the primary stalls |
| `hedge-delay-ms` | u64 | dynamic | Optional fixed stagger delay in ms (omit for dynamic `2 * RTT` in `[250..800ms]`) |
| `slow-throughput-kbps` | f64 | `200` | Throughput threshold (KiB/s) below which large flows incur a slow-node penalty |
| `lazy` | bool | `false` | Probe only when the group carries user traffic |
| `expected-status` | string | — | Probe success expression, e.g. `204` |

```yaml
- name: Auto-Best
  type: auto
  proxies:
    - "HK-IEPL-*"
    - "HK-*"
    - "SG-*"
  url: https://www.gstatic.com/generate_204
  interval: 180
  tolerance: 50
  min-stay: 60
  promotion-streak: 2
  dial-failover: true
  hedge-dial: true
```

## `load-balance` — distribute

Spreads connections across members.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `strategy` | string | `round-robin` | `round-robin` or `consistent-hashing` |
| `url` | string | `https://www.gstatic.com/generate_204` | Single-hop member health-check URL |
| `chain-url` | string | — | Optional URL for active `[member, proxy]` `dialer-proxy` chain probes (auto-falls back to `https://www.gstatic.com/generate_204` when `url` targets the chained server itself) |
| `interval` | u64 | — | Probe interval in seconds |
| `lazy` | bool | `false` | Probe only when in use — housekeeping traffic does not count |
| `expected-status` | string | — | Probe success expression, e.g. `204` |
| `dial-failover` | bool | `false` | Opt-in sliding-window circuit breaker + sequential TCP failover to the next healthy member |
| `hedge-dial` | bool | `false` | Opt-in staggered concurrent TCP dial when the primary stalls |
| `hedge-delay-ms` | u64 | dynamic | Optional fixed stagger delay (ms) before launching the hedged dial |

`consistent-hashing` pins each *destination* to the same node (mihomo
`getKey`: an IP-literal destination is used verbatim, a domain is reduced to
its registrable eTLD+1 — so all of `example.com`'s hosts share one node).
An unknown strategy is a hard error.

```yaml
- name: Balance
  type: load-balance
  proxies: [n1, n2, n3]
  strategy: consistent-hashing
```

## `relay` — chain hops

Chains members in series: `A → B → C`. Requires **at least 2** proxies (fewer is a hard
error). `url`, `chain-url`, `interval`, `lazy`, `tolerance` and `expected-status` are ignored (with a
warning): `relay` runs no health-check task. A relay is static-only — provider fields
(`use`, `include-all`, `include-all-providers`, `filter`, `exclude-filter`,
`exclude-type`) are ignored with a warning as well.

```yaml
- name: Relay
  type: relay
  proxies: [bridge, exit]
```

## Health checks

`url-test`, `auto`, `fallback` and `load-balance` groups run a background health-check task;
`select` and `relay` do not. You can also trigger probes on demand through the REST API:

- `GET /proxies/{name}/delay` — probe one proxy.
- `GET /group/{name}/delay` — probe every member of a group; the answer lists the
  members that passed within the timeout, and is a 504 only when none did.

See the [REST API reference](../reference/rest-api).
