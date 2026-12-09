---
name: ohmyrust
description: >-
  Autonomous Rust engineering skill and CLI toolkit for AI coding agents.
  Scaffolds clean Rust projects (CLI, library, Axum service, workspace, GPU GUIs:
  anomalyco/rune, GPUI, Iced, egui), audits environments and RUSTC_WRAPPER conflicts
  (kache, cargo-steward, cargo-gc, rust-cache), accelerates inner loops (blaze, relax,
  cranelift, bacon, nextest), enforces BeautifulRust lints and 20 static anti-pattern
  checks, manages ./target disk bloat, and guides parity-verified porting
  (fast-anything, rust-anything). Do not use for non-Rust projects with no Rust migration goal.
---

# ohmyrust

Actionable Rust engineering workflow for AI coding agents: **bootstrap -> audit -> iterate -> clean -> gate**, backed by a zero-dependency pure-Rust `ohmyrust` CLI and persistent project memory (`.ohmyrust/project.json`).

## Project CLI

From the `meow-rs` root, use `./.ohmyrust/bin/ohmyrust.exe` on Windows or `./.ohmyrust/bin/ohmyrust` on other platforms wherever the examples below use `ohmyrust`.

Run this command from the repository root to install the pinned CLI after a fresh checkout.

```bash
cargo install --git https://github.com/agnogad/ohmyrust --rev 277d9a33b4d8835ffce416f0d535c95753ab49b2 --locked --root .ohmyrust --no-track
```

## MCP-First Execution & Commands

If the `ohmyrust` MCP server is connected, **automatically prefer its native MCP tools** (`ohmyrust_doctor`, `ohmyrust_init`, `ohmyrust_audit`, `ohmyrust_waive`, `ohmyrust_fix`, `ohmyrust_gate`, `ohmyrust_deps`, `ohmyrust_timings`, `ohmyrust_port`, `ohmyrust_clean`, `ohmyrust_new`) instead of spawning shell commands. Fall back to the `ohmyrust` CLI when MCP is not configured.

Auto-install into all detected harnesses (`claude`, `codex`, `gemini`, `antigravity`, `antigravity-cli`, `cursor`, `opencode`, `copilot`):
```bash
ohmyrust mcp install         # or: ohmyrust install --mcp
```

Match the user's intent to a tool or command before editing Rust code:

| Command | Invocation | When to Use |
|---|---|---|
| `install` | `ohmyrust install [--project [dir]] [--target <name>] [--all]` | Installing the embedded `ohmyrust` skill bundle into coding agent directories |
| `new <kind> <name>` | `ohmyrust new <cli\|lib\|service\|workspace\|rune-gui\|gpui\|iced\|egui> <name> [--cwd <dir>] [--linker mold] [--ci github] --json` | Starting a new Rust project or workspace with strict lints, `deny.toml`, `justfile`, and `.ohmyrust/project.json` already wired |
| `doctor` | `ohmyrust doctor --json --cwd <root>` | Entering an existing Rust repo: detects installed tools, `RUSTC_WRAPPER` conflicts, `tokio` full-in-lib bloat, edition, and workspace state |
| `init` | `ohmyrust init --cwd <root> --apply [--linker mold] [--ci github] [--hooks]` | Retrofitting an existing Rust repo with `BeautifulRust` lints, `clippy.toml`, `deny.toml`, `justfile`, CI, git/agent hooks, and `.ohmyrust/project.json` |
| `audit` | `ohmyrust audit --cwd <root> [--changed] [--strict] [--format sarif\|github] [--min-score N] [--rule R1,R2] [--exclude d1,d2] [--list-rules] --json` | Sub-50ms parallel zero-compile scan for 20 anti-patterns (`PROD_UNWRAP`, `MUTEX_ACROSS_AWAIT`, `UNBOUNDED_CHANNEL`, `OPENSSL_SYS_DEP`, etc.) + `// ohmyrust:allow RULE reason="..."` inline waivers |
| `waive` | `ohmyrust waive <RULE_ID> --reason "..." [--file <path>] --cwd <root>` | Recording a justified rule waiver in `.ohmyrust/project.json` |
| `fix` | `ohmyrust fix --cwd <root> [--apply] [--resolve-wrapper kache] [--pin-git] [--json]` | Applying safe `init` configs, `cargo fmt`, `cargo clippy --fix`, `RUSTC_WRAPPER` resolution, git dep pinning, `#[allow]` reasons, and re-auditing |
| `deps` | `ohmyrust deps --cwd <root> [--json]` | Parsing `Cargo.lock` for duplicate crate versions, `openssl-sys`, and offline `cargo audit` findings |
| `timings` | `ohmyrust timings --cwd <root> [--run] [--json]` | Parsing `cargo build --timings` to aggregate slowest compiled crates |
| `mcp` | `ohmyrust mcp` | Running a stdio JSON-RPC 2.0 MCP server (11 tools) for AI coding agents |
| `clean` | `ohmyrust clean --cwd <root> [--apply] [--min-mb N] --json` | Inspecting `./target` disk usage and compacting stale artifacts via `cargo-gc`, `cargo-steward`, or built-in incremental cleanup |
| `gate` | `ohmyrust gate --cwd <root> [--strict] [--fail-fast] [--skip s1,s2] --json` | Pre-completion gate: runs `audit` -> `fmt` -> `clippy -D warnings` -> `nextest`/`test` -> `doctest` -> `deny` -> `machete` (`--strict` fails on `degraded`) |
| `port` | `ohmyrust port --cwd <root> [--json]` (and `references/porting-to-rust.md`) | Analyzing non-Rust codebases (`fast-anything` vs `rust-anything`) and detecting FFI bridges |

### Step 1: Pre-Flight & Project Memory
1. Check if `.ohmyrust/project.json` exists in `<project-root>`. If present, honor its locked decisions (`kind`, `linker`, `ci`, `gui`, `lints`) instead of re-asking.
2. Run `ohmyrust doctor --json --cwd <project-root>` to inspect installed binaries and detect `RUSTC_WRAPPER` conflicts (`exit_code: 2` blocks until resolved).

### Step 2: Pick One Tool Per Layer (Never Stack Conflicting Wrappers)
- **Build Cache & `./target` Hygiene** ([`references/build-and-cache.md`](references/build-and-cache.md)): `kache` (shared content-addressed `RUSTC_WRAPPER`) OR `cargo-steward` (multi-worktree CoW warm starts) — never both; `cargo-gc` (subcommand wrapper for single-worktree `./target` compaction); `Swatinem/rust-cache@v2` (CI); `mold`/`lld` (fast linker).
- **Fast Inner Loop & Testing** ([`references/fast-iteration.md`](references/fast-iteration.md)): `bacon` + `cargo-nextest` (default), `rustc_codegen_cranelift` (nightly dev codegen), `blaze` (ex-`ra-jit`, MIR incremental), `relax` (live JIT), `cargo-llvm-cov` (`--json` uncovered lines), `cargo-mutants`, `cargo-hakari`.
- **Idiomatic Rust & Agent Guardrails** ([`references/idiomatic-and-lints.md`](references/idiomatic-and-lints.md), [`references/agent-pitfalls.md`](references/agent-pitfalls.md)): `BeautifulRust` (`max-fn-params-bools = 0`, no prod `.unwrap()`, `// SAFETY:`, `reason = "..."`), `await_holding_lock = "deny"`, `cargo-deny`, `cargo-audit`, `miri`.
- **Crates, Blueprints & GPU GUI** ([`references/crate-stack.md`](references/crate-stack.md), [`references/project-templates.md`](references/project-templates.md)): Battle-tested defaults + GPU GUIs: `anomalyco/rune` (`rune-kit`, headless PNG/AccessKit verification; pin a specific `dev` git `rev`), `gpui` + `gpui-component` (120 FPS Zed engine), `iced` (Elm architecture + `wgpu`), and `egui`/`eframe` (immediate-mode tools).

## Non-Negotiable Engineering Floor

1. **One `RUSTC_WRAPPER` only:** Never configure `kache`, `sccache`, and `cargo-steward` simultaneously.
2. **Bounded `./target`:** Run `ohmyrust clean` or wrap Cargo with `cargo gc` / `cargo steward` in long autonomous loops.
3. **Zero production panics or silent drops:** `.unwrap()`, `.expect()`, and `let _ = <fallible_io>` are banned outside `#[cfg(test)]`.
4. **Explicit `unsafe` & lint suppressions:** Every `unsafe` block requires `// SAFETY:`; every `#[allow(...)]` requires `reason = "..."`.
5. **No lazy `.clone()` / async blocking:** Fix ownership with borrowing (`&str`, `&[T]`) first; never hold `std::sync::MutexGuard` across `.await` or call `std::fs` inside `async fn`.
6. **Honest verification:** Never claim a gate passed if `ohmyrust gate` or `ohmyrust doctor` marked it `degraded` or failed.
