#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

DURATION="${DURATION:-10}"
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
BENCH_DIR="$TARGET_DIR/bench"

# The steady leg samples the middle third of the window — catch a too-
# short duration now instead of after the ~10 min main run.
if [ "$DURATION" -lt 3 ]; then
    echo "DURATION=$DURATION too short — the steady leg needs >= 3 s" >&2
    exit 1
fi

if [ "${SKIP_BUILD:-0}" != "1" ]; then
    echo "=== Building meow-rs (release) ==="
    cargo build --locked --release -p meow-app -p meow-bench
fi

PLATFORM="$(uname -s)"
EXE=""
case "$PLATFORM" in
    MINGW*|MSYS*|CYGWIN*) EXE=".exe" ;;
esac
RUST_BINARY="$TARGET_DIR/release/meow$EXE"
BENCH_BINARY="$TARGET_DIR/release/meow-bench$EXE"
if [ ! -x "$RUST_BINARY" ] || [ ! -x "$BENCH_BINARY" ]; then
    echo "Release binaries missing ($RUST_BINARY / $BENCH_BINARY); unset SKIP_BUILD or build first" >&2
    exit 1
fi

echo ""
echo "=== Binary sizes ==="
RUST_SIZE="$(du -h "$RUST_BINARY" | cut -f1)"
echo "Rust: $RUST_SIZE"

echo ""
echo "=== Running benchmarks ==="
mkdir -p "$BENCH_DIR"
matrix_args=()
if [ -n "${MIHOMO_BINARY:-}" ]; then
    matrix_args=(--go-binary "$MIHOMO_BINARY" --server-inbound)
fi

"$BENCH_BINARY" \
    --rust-binary "$RUST_BINARY" \
    --config config-bench.yaml \
    --proxy-config config-bench-vless.yaml \
    --dns-config config-bench-dns.yaml \
    --dns-port 15353 \
    --duration "$DURATION" \
    --output "$BENCH_DIR/results.json" \
    "${matrix_args[@]}" \
    --markdown

ARCHIVE="docs/benchmarks/tcp-throughput-746.md"
if [ -r "$ARCHIVE" ]; then
    echo ""
    echo "=== Archived direct throughput (Gbps) ==="
    echo "mihomo v1.19.31, Apple M4 / macOS 27.0, 2026-10-10. Source: $ARCHIVE"
    sed -n '/^| Workload | meow | mihomo | Relative difference |[[:space:]]*$/,/^[[:space:]]*$/p' "$ARCHIVE"
fi

# Standalone legs (#558): the ADR-0011 footprint collectors, then
# config-reload under live load LAST — a failed reload exits non-zero
# (a regression signal that must fail the run), and ordering it last
# keeps the footprint trend points from being skipped on that day.
# Redirect stderr into stdout for these three invocations so `tee results.md`
# captures their summary lines instead of leaving blank headings.
echo ""
echo "=== Footprint: idle connections ==="
"$BENCH_BINARY" \
    --rust-binary "$RUST_BINARY" \
    --config config-bench.yaml \
    --only idle \
    --output "$BENCH_DIR/idle.json" 2>&1

echo ""
echo "=== Footprint: steady state ==="
"$BENCH_BINARY" \
    --rust-binary "$RUST_BINARY" \
    --config config-bench.yaml \
    --only steady \
    --duration "$DURATION" \
    --output "$BENCH_DIR/steady.json" 2>&1

# The idle leg (10k held conns) and the steady leg (tight conn churn)
# leave both ends of every loopback conn in TIME_WAIT.  macOS allocates
# ephemeral ports per local address (16k range, 2×MSL ≈ 30 s), so the
# reload leg's pre-probe can find no free port and fail before any PUT
# runs.  Linux picks ports per 4-tuple and reuses loopback TIME_WAIT
# (tcp_tw_reuse=2), so the wait is macOS-only.
if [ "$PLATFORM" = Darwin ]; then
    echo ""
    echo "=== Waiting 60s for ephemeral ports to recycle before reload ==="
    sleep 60
fi

echo ""
echo "=== Config-reload workload ==="
"$BENCH_BINARY" \
    --rust-binary "$RUST_BINARY" \
    --only reload \
    --reload-config config-bench-reload.yaml \
    --duration "$DURATION" \
    --reloads 10 \
    --output "$BENCH_DIR/reload.json" 2>&1

echo ""
echo "Results saved to $BENCH_DIR/"
