use crate::bench_connrate::ConnRateResult;
use crate::bench_dns::DnsResult;
use crate::bench_latency::LatencyResult;
use crate::bench_throughput::ThroughputResult;

#[derive(Debug, Clone, serde::Serialize)]
pub struct BenchmarkResults {
    pub target: String,
    pub binary_size_bytes: u64,
    pub rss_idle_bytes: u64,
    pub rss_load_bytes: u64,
    pub throughput: Vec<ThroughputResult>,
    /// `None` when a `--only` run skipped the workload — never a zeroed
    /// struct, so consumers can distinguish "not measured" from "measured 0".
    pub latency: Option<LatencyResult>,
    pub conn_rate: Option<ConnRateResult>,
    pub dns: Option<DnsResult>,
}

/// Provenance for a run: enough to tell two artifacts apart without
/// joining run IDs back to commits through the CI API. All fields are
/// best-effort — missing metadata degrades to `None`, never an error.
#[derive(Debug, serde::Serialize)]
pub struct BenchMeta {
    /// `CARGO_PKG_VERSION` of the meow-bench build (tracks the workspace).
    pub meow_version: String,
    /// What the *tested* binary reports via `-v` (e.g. "Meow Meta
    /// 0.21.2") — unlike `git_sha` this follows `--rust-binary`, so a
    /// foreign or stale binary can't be mislabeled by the checkout's HEAD.
    pub tested_version: Option<String>,
    /// `git rev-parse HEAD` when run inside a checkout. Describes the
    /// harness source tree, NOT necessarily the tested binary.
    pub git_sha: Option<String>,
    /// `rustc --version` output (the toolchain on PATH, not necessarily
    /// the one that built the tested binary).
    pub rustc: Option<String>,
    pub proxied_peer: Option<&'static str>,
    /// e.g. "linux-x86_64", "macos-aarch64".
    pub platform: String,
    /// Steady-state duration per workload as *invoked*. Contrast with
    /// `conn_rate.duration_secs`, which is the *measured* elapsed time.
    pub duration_secs: u64,
}

#[derive(Debug, serde::Serialize)]
pub struct BenchmarkReport {
    pub meta: BenchMeta,
    /// `None` on a `--only proxied` run (the direct leg is skipped).
    pub rust: Option<BenchmarkResults>,
    /// W1–W3 through the local VLESS fixture.
    pub rust_proxied: Option<BenchmarkResults>,
}

fn fmt_dns_rows(rust: Option<&DnsResult>) -> String {
    match rust {
        Some(r) => format!(
            "| DNS QPS | {:.0} |\n| DNS p99 latency | {:.0} µs |\n",
            r.qps, r.p99_us,
        ),
        None => String::new(),
    }
}

fn fmt_bytes(b: u64) -> String {
    let mb = b as f64 / (1024.0 * 1024.0);
    format!("{mb:.1} MB")
}

fn fmt_meta_line(meta: &BenchMeta) -> String {
    let sha = meta
        .git_sha
        .as_deref()
        .map_or_else(String::new, |s| format!(" `{}`", s.get(..10).unwrap_or(s)));
    let rustc = meta
        .rustc
        .as_deref()
        .map_or_else(String::new, |s| format!(" · {s}"));
    // Prefer the tested binary's own `-v` report; fall back to the
    // harness's package version (equal whenever they share a build).
    let tested = meta
        .tested_version
        .as_deref()
        .map_or(meta.meow_version.as_str(), |s| {
            s.strip_prefix("Meow Meta ").unwrap_or(s)
        });
    format!("meow-rs {tested}{sha}{rustc}")
}

fn render_leg(r: &BenchmarkResults, heading: &str) -> String {
    // `None` when a `--only` run skipped throughput entirely.
    let headline_tp = r
        .throughput
        .iter()
        .find(|t| t.label.starts_with("64 MB"))
        .or_else(|| r.throughput.last());
    let rust_tp_str =
        headline_tp.map_or_else(|| "N/A".to_string(), |t| format!("{:.2} Gbps", t.gbps));
    let us = |v: Option<f64>| v.map_or_else(|| "N/A".to_string(), |v| format!("{v:.0} us"));
    let num = |v: Option<f64>| v.map_or_else(|| "N/A".to_string(), |v| format!("{v:.0}"));
    let lat_p50 = r.latency.as_ref().map(|l| l.p50_us);
    let lat_p99 = r.latency.as_ref().map(|l| l.p99_us);
    let cr = r.conn_rate.as_ref().map(|c| c.connections_per_sec);

    format!(
        r#"{heading}

| Metric | meow-rs |
|--------|-------------|
| Binary size (stripped) | {} |
| RSS idle | {} |
| RSS under load | {} |
| TCP throughput (64 MB) | {} |
| Latency p50 | {} |
| Latency p99 | {} |
| Connections/sec | {} |
{}"#,
        fmt_bytes(r.binary_size_bytes),
        fmt_bytes(r.rss_idle_bytes),
        fmt_bytes(r.rss_load_bytes),
        rust_tp_str,
        us(lat_p50),
        us(lat_p99),
        num(cr),
        fmt_dns_rows(r.dns.as_ref()),
    )
}

pub fn render_markdown(report: &BenchmarkReport) -> String {
    let mut out = format!(
        "## Benchmarks\n\nMeasured on {}, loopback (`127.0.0.1`). Run with `bash bench.sh`.\n\n{}\n",
        report.meta.platform,
        fmt_meta_line(&report.meta),
    );
    if let Some(r) = &report.rust {
        out.push_str(&render_leg(
            r,
            "### Direct (`mode: direct`, mixed listener)",
        ));
    }
    if let Some(r) = &report.rust_proxied {
        out.push_str(&render_leg(
            r,
            "### Proxied (SOCKS5 → VLESS adapter → Rust fixture → echo)",
        ));
    }
    out
}
