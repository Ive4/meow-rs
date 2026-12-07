# meow-rs 0.30.0-f4 代理服务基座 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task in the current session. Steps use checkbox syntax for tracking.

**Goal** 逐项交付用户选定的 22 项范围和子项，并完成 GNU 产品本地验收。

**Architecture** 先修真实配置入口与数据面，再分平台和协议推进。每项复用工作区既有运行接口，以可控对端验证，所有结果通过后独立提交。

**Tech Stack** Rust 1.100.1、Cargo、Tokio、go 对照、现有原生和嵌入 Core、Clash of Rust GUI/TUI/CLI。

**Spec** [meow-rs 0.30.0-f4 代理服务基座设计](../specs/2026-12-07-meow-f4-proxy-service-design.md)

## Global Constraints

- 工作分支 `0.30.0-f4` 起自 `898daaf6126e31b19cfba7e63245291870e5c2b3`。保持官方 `0.30.0`，发行任务将维护号由 `3` 改为 `4`。
- 对照 Mihomo `v1.19.34` 的 `0455d0d28c4526937380505153e65a843d8612e8`。用临时目录及环回对端执行诊断与互通用例，密钥与公开节点凭据留在工作树之外。
- Windows x64 GNU 与 Linux x64 GNU 均用 Rust 1.100.1。系统代理、TUN、路由和 DNS 改动在隔离来宾执行。原生、模拟、交叉构建各自留证。
- 改动范围为 meow-rs。保留默认 `/ui` 和 `external-ui`。Clash of Rust 的 GUI、TUI 和 CLI 使用现有入口与本地制品验收，保留其已有编辑。
- 一次一项。目标测试、受影响回归、评审和独立本地提交均通过后，登记完整 SHA 并开始下一项。门槛失败就在本项排查。macOS 在其余功能之后按已批准的延期安排验收。

## Review Focus

- C03–C07 坏候选不能破坏仍可用的配置、age 文件、监听与已有 TCP 流。
- D02、D17–D19 DNS 报文和各资源更新能向真实调用方呈现可区分失败。
- T01–T13 还原的是隔离 OS 中实际出现的路由、DNS 与设备状态。
- P/O/I 只有配置校验和同一实现的握手成功时，互通门槛仍要验证真实客户端字节。
- V01–V09 生产特性、运行制品、控制器和客户端版本来自同次源码候选。

---

## 文件职责

- [配置、托管与控制器](2026-12-07-meow-f4-config-controller.md) 放置配置来源、事务、监听生效和管理接口任务。
- [DNS、嗅探与资源](2026-12-07-meow-f4-dns-and-providers.md) 放置 resolver、嗅探、GeoData 与 provider 任务。
- [托管进程网络与 TUN](2026-12-07-meow-f4-managed-tun.md) 放置平台路由、DNS 和数据路径任务。
- [现有出站](2026-12-07-meow-f4-existing-outbounds.md)、[新出站](2026-12-07-meow-f4-new-outbounds.md)、[入站](2026-12-07-meow-f4-new-inbounds.md) 分别说明各协议端到端和已有行为回归。
- `integrations/flclash/{Cargo.toml,Cargo.lock,tests/process_ipc.rs}` 维护 meow-rs 仓内嵌入产品的构建和 IPC 测试。
- `docs/{mihomo-api-compatibility,flclash-core}.md` 逐项维护实现模式、已验证平台和差异。`crates/meow-common/fork-revision.txt` 由版本任务修改。

## 执行顺序

在本会话用 Superpowers `executing-plans`。同一行的任务按编号从小到大执行，整行完成后进入下一行。文档中引用的后置回归在其可用时运行。

| 顺序 | 任务 | 前提或输出 |
| --- | --- | --- |
| 1 | [C01–C07](2026-12-07-meow-f4-config-controller.md#c01-合并静态与-provider-组成员) | 静态/动态成员、配置预检、托管与监听热更 |
| 2 | [D01–D05](2026-12-07-meow-f4-dns-and-providers.md#d01-fake-ip-有序规则模式) | DNS 报文、嗅探优先级与 DNS 节点环路 |
| 3 | [C08–C10](2026-12-07-meow-f4-config-controller.md#c08-限制托管-geodata-资源路径) | 迁入路径、插件与 Linux 信任链补丁行为 |
| 4 | [D06–D19](2026-12-07-meow-f4-dns-and-providers.md#d06-惰性查询-fallback-解析器) | DNS 可调行为与资源事务 |
| 5 | [C13–C16](2026-12-07-meow-f4-config-controller.md#c13-启用控制器-doh-路径) | 用 D02 DNS 路径及现有连接快照扩展控制器 |
| 6 | [T01–T02](2026-12-07-meow-f4-managed-tun.md#t01-管理-linux-tun-的-per-link-dns) → [C11](2026-12-07-meow-f4-config-controller.md#c11-绑定-windows-托管进程租约) | 建好两平台网络生命周期，再在 Windows 关闭宿主租约 |
| 7 | [T03–T12](2026-12-07-meow-f4-managed-tun.md#t03-linux-strict-route) → [C12](2026-12-07-meow-f4-config-controller.md#c12-长驻托管进程和-tui-退出回归) | 原生 TUN 转发和恢复，随后做服务长驻与 TUI 恢复 |
| 8 | [P01–P18](2026-12-07-meow-f4-existing-outbounds.md#p01-wireguard-多-peer-与前缀选路) | 逐个现有传输通过独立对端，再给新入站复用 |
| 9 | [O01–O07](2026-12-07-meow-f4-new-outbounds.md#o01-shadowquic-出站) | 各出站独立验收，完成用户态后端矩阵 |
| 10 | [I01–I28](2026-12-07-meow-f4-new-inbounds.md#i01-命名-tunnel-入站) | 新入站和已有入站扩展独立验收 |
| 11 | [V01–V08](#v01-对齐独立-meow-与嵌入-core-的-ssr) | 七种发行特性分别验收，再做两平台集成 |
| 12 | [T13](2026-12-07-meow-f4-managed-tun.md#t13-macos-utun-严格路由和-dns-恢复) 与 [V09](#v09-递增-fork-维护号并核对制品) | Mac 隔离来宾具备条件时先执行 T13。延续已确认的延期安排，来宾未就绪时先完成 GNU 发行验收和 V09，记录 T13 待验。 |

T13 放在其他功能门槛完成后。用户开启 macOS 来宾后才开始该项，使用真实管理员网络状态快照验收。开始后若用例失败则留在 T13 排查。f4 发布验收范围为 Windows x64 GNU 和 Linux x64 GNU，macOS 状态在验收清单单列。

## 需求追踪

| 需求 | 任务 | 验收观测 |
| --- | --- | --- |
| 1 | C01 | `include-all` 静态和动态成员、过滤、同名与刷新 |
| 2 | C02 | inline payload 加载、测试流量、筛选、失败回退 |
| 3 | C05、C06，托管限制 C04 | 原始 YAML、旧 Base64、空对象持久重载、age 文件保护 |
| 4 | C07 | 三个 TCP 监听、已有流、占用回退、显式重启字段 |
| 5 | C04 | 托管内联、文件越界、候选校验与真实宿主启动 |
| 6 | D01 | 有序 Fake-IP 策略、A/AAAA |
| 7 | D02 | 实际 DNS RCODE、TTL、节和失败反馈 |
| 8 | D03 | 源/目的地址排除，CIDR 与规则集 |
| 9 | D04 | 协议覆盖、原地址、嗅探域名和拨号目标 |
| 10 | T01 | Linux 特定链路 DNS 应用、部分失败和退出恢复 |
| 11 | C03 | `-t` 与热更指出规则目标和 provider 缺口 |
| 12 | C12、V08 | 反复重载、失败刷新、TUI 退出与后台、已用资源 |
| 13 | C08、C09、C10、C11、D05、T01、T02、T13 | GeoData、外部插件、健康检查、宿主租约、DNS 环、各平台托管补丁 |
| 14 | D06–D14 | fallback、缓存、Fake-IP TTL、IPv6、超时、mark、DHCP、DoH、geosite |
| 15 | D15–D19 | DAT、loader/matcher、大小限制、ETag、bundle，GeoData 热更回归 |
| 16 | T03–T13 | 分平台 strict-route，Linux auto-redirect、动态路由、接口/UID/端口、出口切换、DNS 与实际堆栈 |
| 17 | P01–P18 | WireGuard、XHTTP、VMess、Trojan、Hysteria、TUIC、Mieru、Snell、MASQUE 的各项传输 |
| 18 | O01–O07 | ShadowQUIC、Gost Relay、Sudoku、OpenVPN、Tailscale、ZeroTier、EasyTier |
| 19 | I01–I28 | 命名 tunnel、顶层 tunnels、十种服务协议和现有 SS、AnyTLS、VLESS 扩展 |
| 20 | V01–V07 | SSR、Hysteria v1、TUIC、SSH、Mieru、MASQUE、TrustTunnel H3 |
| 21 | C13–C16 | DoH 路径、mTLS/换证、控制器 mark、真实 providerChains |
| 22 | T13 | Apple Silicon/Intel utun 原生证据和跨架构交叉构建记录 |
| 版本验收 | V08、V09 | 双 GNU 平台入口、内置/外置 UI、age、客户端、命令输出与维护号 |

## 开工核对

- 执行 `git branch --show-current`、`git rev-parse HEAD`、`git status --short`、`git submodule status --recursive`，读取 `AGENTS.md`、`CLAUDE.md`、`docs/mihomo-api-compatibility.md` 和 `docs/flclash-core.md`。本地开发分支应为 `0.30.0-f4`，版本维护号应为 `3`。保留已有工作与暂存内容。
- 检查本地 Go 参考的 HEAD 为 `0455d0d28c4526937380505153e65a843d8612e8`。对照 [Mihomo v1.19.34 发布](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34)，运行 `go build -o <fixture-dir>/mihomo .`，检查 `mihomo -v`。记录构建参数、fixture 版本和哈希。
- 核对 Clash of Rust 的对应集成测试、锁定代码和 `resources/meow-desktop.patch`。将补丁、原始客户端和候选产物分别登记。工作树已有变更用独立打包目录保留，产品验收以明确的二进制路径和 SHA256 绑定被测构建。
- Windows PowerShell 设置 `$env:RUSTUP_TOOLCHAIN = '1.100.1-x86_64-pc-windows-gnu'`。Linux 来宾设置 `export RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu`。各自运行 `rustc -vV`、`cargo -V`，检查 1.100.1 与相应 host target。显式选择 GNU 工具链，源仓库的最低版本和 CI pin 继续按现有约定。
- 对每项有真实客户端/对端的测试给出受控本地配置和测试数据，将 Go 二进制绝对路径设为 `MEOW_TEST_MIHOMO_EXE`，沿用协议测试已有的其它 fixture 环境变量。新互通测试检查依赖样本并在缺失时失败。需官方专用对端时检出已知版本，保存构建命令和 SHA256。TLS 用临时测试 CA，测试密码、密钥和源配置留在临时目录。系统改动在隔离来宾中执行，记录状态和退出清理。

## 每项提交门槛

1. 在正常入口写最小失败用例并运行指定命令，记录能证明功能缺口的失败输出。已有行为回归或实机证据任务可以记录基线已通过的输出并提交新增回归，保持每项有独立的变化与验证结果。
2. 做最小实现，复跑目标测试和任务列出的回归。对带 `--ignored` 的选定场景显式运行，记录实际执行测试数与端到端结果。使用 `--locked`，依赖锁有本项授权变更时纳入提交。平台环境不足时先修复或准备后继续当前项。
3. 按 `AGENTS.md` 和 `CLAUDE.md` 的 Regression Bar 运行仓库检查。至少包含下面的基础命令，并运行 Regression Bar 中普通集成目标和本项相关特性、显式对端与架构约束。修改嵌入 Core 的任务也运行其独立 workspace 检查。未运行的目标按元素登记为待验。
4. 按 `requesting-code-review` 检查当前 diff 和任务的可观察结果。处理发现并重跑受影响用例。按 `verification-before-completion` 对照命令、退出码、通过计数与真实输出。
5. 运行 `git diff --check` 和 `git diff --cached --check`，用 `git diff --cached --name-only` 核对暂存边界。对任务路径使用显式的 `git add -- <该项文件>` 或交互暂存本项 hunks。用任务的 commit message 创建本地提交，`git rev-parse HEAD` 取完整 SHA，`git show --name-only --format=oneline HEAD` 核对。待当前项完整取得 SHA 后再开始下一项。
6. 在会话记录任务 ID、测试和环境、是否实际转发、评审及修复、制品哈希、完整 Git SHA 与下一项。V08 更新兼容矩阵中的证据索引。提交限本地。

~~~text
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --no-default-features -- -D warnings
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo clippy --locked -p meow-common --all-targets -- -D warnings
cargo test --locked -p meow-common --lib -- logbook traffic_ledger
cargo test --locked -p meow-listener --all-features --lib udp_port_53
cargo test --locked -p meow-api --test api_test
cargo fmt --manifest-path integrations/flclash/Cargo.toml --all -- --check
cargo clippy --locked --manifest-path integrations/flclash/Cargo.toml --all-targets -- -D warnings
~~~

运行 `cargo doc --locked --workspace --no-deps` 时为当前进程设置 `RUSTDOCFLAGS=-D warnings`。需专用网络、CA、工作目录或对端 的命令在对应隔离环境执行。基线出错时登记证据，留在当前项目排除问题。

## 产品矩阵与客户端验收

~~~text
cargo tree --locked -p meow-app -e normal,build --format "{p} [{f}]"
cargo tree --locked --manifest-path integrations/flclash/Cargo.toml -e normal,build --format "{p} [{f}]"
cargo build --locked --release -p meow-app --bin meow
cargo build --locked --release --manifest-path integrations/flclash/Cargo.toml --bin FlClashCore
~~~

- 在 Windows/Linux 原生 GNU 环境分别运行。读取 Cargo `--message-format=json` 中 `compiler-artifact.executable` 确定当次真正的输出。版本号、能力图、绝对路径、文件哈希和 runtime 流量分别登记。`meow -f <case> -t` 或成功启动只能证明加载，测试还需证明代理 TCP 与协议声明的 UDP。嵌入 Core 从 `process_ipc.rs` 的 `initClash` 及配置应用请求走生产 IPC。
- 从干净的客户端测试入口启动 `cargo test --locked -p clash-of-rust --test core_integration http_rule_provider_survives_subscription_refresh -- --ignored --exact`，使用 `MEOW_TEST_RESOURCES` 指向待测资源目录。比对生效规则，20 次失败与恢复由 C12 另记。
- 在独立 Windows x64 或 Linux x64 来宾中，使用客户端的 `python scripts/test-proxy-modes.py --test-binary <core_integration-binary> --bundle <local-bundle>` 运行 `basic_system_proxy_and_tun`。使用含 `cor` 的实际包，记录 `MEOW_TEST_CLI` 指向同一包的 CLI。检查正常和故障退出后的系统代理、路由和 DNS。
- 使用同一台隔离来宾的真实 GUI/TUI/CLI 读取控制器版本、规则与连接，验证 DNS 和日志，并通过 GUI/TUI 执行一次候选配置更换。打开再退出 TUI，控制器 PID、代理回显和监听继续可用。已有托管补丁仍需应用的部分记在产品证据里，候选试验用客户端原生打包流程和临时资源完成。
- 内置网页 `GET /ui` 与 wildcard、配置 `external-ui` 的文件回归。CLI 的 age 二进制、装甲后量子密钥和 provider 路径以 `cargo test --locked -p meow-app --test age_config_test` 及 `cargo test --locked -p meow-app --test offline_config_test age_config_run_fetches_encrypted_provider_without_writing_plaintext -- --exact` 复验。

## 构建与发行任务

### V01 对齐独立 meow 与嵌入 Core 的 SSR

**Files** Modify `integrations/flclash/Cargo.toml` · Modify `integrations/flclash/Cargo.lock` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/flclash-core.md` · Modify `docs/mihomo-api-compatibility.md` · Test `integrations/flclash/tests/process_ipc.rs`

**Interfaces** 消费现有 meow-app ssr feature 与 meow-config/ssr。接入独立默认 full 和嵌入 Core 的正常构建链中当前缺少的边，保持 minimal 的语义。

- [ ] 增加 `native_and_bridge_support_ssr`，按正常入口组织夹具。断言 `assert!(native_config_ok && bridge_config_ok)`、`assert!(required_transfer_ok_for_both_products)`、`assert!(invalid_config_is_rejected_by_both_products)`。
- [ ] 运行 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc native_and_bridge_support_ssr -- --ignored --exact`。基线预期独立或嵌入实际可执行文件拒绝有效配置，或产品功能图缺少该协议。
- [ ] 在 process_ipc 的 start_core 准备 MEOW_F4_NATIVE 和 MEOW_F4_BRIDGE 指向本次 release 的绝对路径。显式 ignore 的新用例读取两制品并从 initClash 走 IPC 的真实配置和流量路径。 以 tests/support/ssr_peer.py 和 MEOW_TEST_SSR_REPO / MEOW_TEST_SSR_OPENSSL 指定的环回 SSR 测试端检查已支持 method/protocol/obfs 和错误密码。 两个发行平台都跑未启用配置校验、坏输入、成功转发和 tree 证据。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 使用本项改动后重新构建的两个 release 制品运行目标测试。Windows/Linux GNU 各登记两份制品 SHA256 和协议连接结果。
- [ ] 运行 `cargo test --locked -p meow-app --test shadowsocksr_outbound ssr_forwards_tcp_and_udp_to_the_reference_server -- --ignored --exact`、`cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc` 与本协议现有显式互通目标。预期默认及编译关闭回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "build: align ssr across meow products"`，登记测试结果、提交 SHA 和下一项。

### V02 对齐独立 meow 与嵌入 Core 的 Hysteria v1

**Files** Modify `integrations/flclash/Cargo.toml` · Modify `integrations/flclash/Cargo.lock` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/flclash-core.md` · Modify `docs/mihomo-api-compatibility.md` · Test `integrations/flclash/tests/process_ipc.rs`

**Interfaces** 消费现有 meow-app hysteria feature 与 meow-config/hysteria。接入独立默认 full 和嵌入 Core 的正常构建链中当前缺少的边，保持 minimal 的语义。

- [ ] 增加 `native_and_bridge_support_hysteria`，按正常入口组织夹具。断言 `assert!(native_config_ok && bridge_config_ok)`、`assert!(required_transfer_ok_for_both_products)`、`assert!(invalid_config_is_rejected_by_both_products)`。
- [ ] 运行 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc native_and_bridge_support_hysteria -- --ignored --exact`。基线预期独立或嵌入实际可执行文件拒绝有效配置，或产品功能图缺少该协议。
- [ ] 复用 V01 的真实制品和 IPC 夹具。 使用现有 MEOW_TEST_HYSTERIA_V1_EXE / MEOW_TEST_HYSTERIA_V1_FRAGMENT_EXE 验证普通 TCP、UDP、分片与无效字段。Linux faketcp 结果引用 P11。 两个发行平台都跑未启用配置校验、坏输入、成功转发和 tree 证据。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 使用本项改动后重新构建的两个 release 制品运行目标测试。Windows/Linux GNU 各登记两份制品 SHA256 和协议连接结果。
- [ ] 运行 `cargo test --locked -p meow-app --test hysteria_outbound hysteria_v1_forwards_tcp_and_udp_to_the_reference_server -- --ignored --exact`、`cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc` 与本协议现有显式互通目标。预期默认及编译关闭回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "build: align hysteria across meow products"`，登记测试结果、提交 SHA 和下一项。

### V03 对齐独立 meow 与嵌入 Core 的 TUIC

**Files** Modify `integrations/flclash/Cargo.toml` · Modify `integrations/flclash/Cargo.lock` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/flclash-core.md` · Modify `docs/mihomo-api-compatibility.md` · Test `integrations/flclash/tests/process_ipc.rs`

**Interfaces** 消费现有 meow-app tuic feature 与 meow-config/tuic。接入独立默认 full 和嵌入 Core 的正常构建链中当前缺少的边，保持 minimal 的语义。

- [ ] 增加 `native_and_bridge_support_tuic`，按正常入口组织夹具。断言 `assert!(native_config_ok && bridge_config_ok)`、`assert!(required_transfer_ok_for_both_products)`、`assert!(invalid_config_is_rejected_by_both_products)`。
- [ ] 运行 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc native_and_bridge_support_tuic -- --ignored --exact`。基线预期独立或嵌入实际可执行文件拒绝有效配置，或产品功能图缺少该协议。
- [ ] 复用 V01 的真实制品和 IPC 夹具。 用 MEOW_TEST_MIHOMO_EXE 的 Go v1.19.34 本地监听，分别观察 TCP、UDP 与 P13 的 stream 模式，并验证坏身份。 两个发行平台都跑未启用配置校验、坏输入、成功转发和 tree 证据。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 使用本项改动后重新构建的两个 release 制品运行目标测试。Windows/Linux GNU 各登记两份制品 SHA256 和协议连接结果。
- [ ] 运行 `cargo test --locked -p meow-app --test tuic_outbound tuic_forwards_tcp_and_udp_to_mihomo -- --ignored --exact`、`cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc` 与本协议现有显式互通目标。预期默认及编译关闭回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "build: align tuic across meow products"`，登记测试结果、提交 SHA 和下一项。

### V04 对齐独立 meow 与嵌入 Core 的 SSH

**Files** Modify `integrations/flclash/Cargo.toml` · Modify `integrations/flclash/Cargo.lock` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/flclash-core.md` · Modify `docs/mihomo-api-compatibility.md` · Test `integrations/flclash/tests/process_ipc.rs`

**Interfaces** 消费现有 meow-app ssh feature 与 meow-config/ssh。接入独立默认 full 和嵌入 Core 的正常构建链中当前缺少的边，保持 minimal 的语义。

- [ ] 增加 `native_and_bridge_support_ssh`，按正常入口组织夹具。断言 `assert!(native_config_ok && bridge_config_ok)`、`assert!(required_transfer_ok_for_both_products)`、`assert!(invalid_config_is_rejected_by_both_products)`。
- [ ] 运行 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc native_and_bridge_support_ssh -- --ignored --exact`。基线预期独立或嵌入实际可执行文件拒绝有效配置，或产品功能图缺少该协议。
- [ ] 复用 V01 的真实制品和 IPC 夹具。 用现有 tests/fixtures/ssh 的 MEOW_TEST_SSH_PEER_EXE 验证 direct-tcpip、host-key 校验、坏凭据和明确的无 UDP 能力。 两个发行平台都跑未启用配置校验、坏输入、成功转发和 tree 证据。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 使用本项改动后重新构建的两个 release 制品运行目标测试。Windows/Linux GNU 各登记两份制品 SHA256 和协议连接结果。
- [ ] 运行 `cargo test --locked -p meow-app --test ssh_outbound ssh_forwards_only_through_authenticated_ssh_channels -- --ignored --exact`、`cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc` 与本协议现有显式互通目标。预期默认及编译关闭回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "build: align ssh across meow products"`，登记测试结果、提交 SHA 和下一项。

### V05 对齐独立 meow 与嵌入 Core 的 Mieru

**Files** Modify `integrations/flclash/Cargo.toml` · Modify `integrations/flclash/Cargo.lock` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/flclash-core.md` · Modify `docs/mihomo-api-compatibility.md` · Test `integrations/flclash/tests/process_ipc.rs`

**Interfaces** 消费现有 meow-app mieru feature 与 meow-config/mieru。接入独立默认 full 和嵌入 Core 的正常构建链中当前缺少的边，保持 minimal 的语义。

- [ ] 增加 `native_and_bridge_support_mieru`，按正常入口组织夹具。断言 `assert!(native_config_ok && bridge_config_ok)`、`assert!(required_transfer_ok_for_both_products)`、`assert!(invalid_config_is_rejected_by_both_products)`。
- [ ] 运行 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc native_and_bridge_support_mieru -- --ignored --exact`。基线预期独立或嵌入实际可执行文件拒绝有效配置，或产品功能图缺少该协议。
- [ ] 复用 V01 的真实制品和 IPC 夹具。 用 tests/fixtures/mieru 的 MEOW_TEST_MIERU_PEER_EXE 完成 TCP/UDP，复用 P14 流量模板并覆盖错误认证。 两个发行平台都跑未启用配置校验、坏输入、成功转发和 tree 证据。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 使用本项改动后重新构建的两个 release 制品运行目标测试。Windows/Linux GNU 各登记两份制品 SHA256 和协议连接结果。
- [ ] 运行 `cargo test --locked -p meow-app --test mieru_outbound mieru_forwards_tcp_and_udp_over_both_transports -- --ignored --exact`、`cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc` 与本协议现有显式互通目标。预期默认及编译关闭回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "build: align mieru across meow products"`，登记测试结果、提交 SHA 和下一项。

### V06 对齐独立 meow 与嵌入 Core 的 MASQUE

**Files** Modify `integrations/flclash/Cargo.toml` · Modify `integrations/flclash/Cargo.lock` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/flclash-core.md` · Modify `docs/mihomo-api-compatibility.md` · Test `integrations/flclash/tests/process_ipc.rs`

**Interfaces** 消费现有 meow-app masque feature 与 meow-config/masque。接入独立默认 full 和嵌入 Core 的正常构建链中当前缺少的边，保持 minimal 的语义。

- [ ] 增加 `native_and_bridge_support_masque`，按正常入口组织夹具。断言 `assert!(native_config_ok && bridge_config_ok)`、`assert!(required_transfer_ok_for_both_products)`、`assert!(invalid_config_is_rejected_by_both_products)`。
- [ ] 运行 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc native_and_bridge_support_masque -- --ignored --exact`。基线预期独立或嵌入实际可执行文件拒绝有效配置，或产品功能图缺少该协议。
- [ ] 复用 V01 的真实制品和 IPC 夹具。 使用 P17/P18 及原 H3 CONNECT-IP 对端，覆盖 H2/H3/H3 L4 和证书错误。 两个发行平台都跑未启用配置校验、坏输入、成功转发和 tree 证据。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 使用本项改动后重新构建的两个 release 制品运行目标测试。Windows/Linux GNU 各登记两份制品 SHA256 和协议连接结果。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions`、`cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc` 与本协议现有显式互通目标。预期默认及编译关闭回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "build: align masque across meow products"`，登记测试结果、提交 SHA 和下一项。

### V07 对齐独立 meow 与嵌入 Core 的 TrustTunnel H3

**Files** Modify `integrations/flclash/Cargo.toml` · Modify `integrations/flclash/Cargo.lock` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/flclash-core.md` · Modify `docs/mihomo-api-compatibility.md` · Test `integrations/flclash/tests/process_ipc.rs`

**Interfaces** 消费现有 meow-app trusttunnel-h3 feature 与 meow-config/trusttunnel-h3。接入独立默认 full 和嵌入 Core 的正常构建链中当前缺少的边，保持 minimal 的语义。

- [ ] 增加 `native_and_bridge_support_trusttunnel_h3`，按正常入口组织夹具。断言 `assert!(native_config_ok && bridge_config_ok)`、`assert!(required_transfer_ok_for_both_products)`、`assert!(invalid_config_is_rejected_by_both_products)`。
- [ ] 运行 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc native_and_bridge_support_trusttunnel_h3 -- --ignored --exact`。基线预期独立或嵌入实际可执行文件拒绝有效配置，或产品功能图缺少该协议。
- [ ] 复用 V01 的真实制品和 IPC 夹具。 使用 TRUSTTUNNEL_SERVER_BIN 的本地 HTTP/3 端点做 TCP 和 UDP，验证 quic: true 并回归旧 H2。 两个发行平台都跑未启用配置校验、坏输入、成功转发和 tree 证据。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 使用本项改动后重新构建的两个 release 制品运行目标测试。Windows/Linux GNU 各登记两份制品 SHA256 和协议连接结果。
- [ ] 运行 `cargo test --locked -p meow-proxy --no-default-features --features trusttunnel-h3 --test trusttunnel_e2e` 与 `cargo test --locked -p meow-config --features trusttunnel-h3 --test trusttunnel_config_test`、`cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc` 与本协议现有显式互通目标。预期默认及编译关闭回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "build: align trusttunnel-h3 across meow products"`，登记测试结果、提交 SHA 和下一项。


### V08 双 GNU 平台集成验收

**Files** Modify `docs/mihomo-api-compatibility.md`、`docs/flclash-core.md`。在本任务中用新建于临时目录的实例配置和现有测试运行，记录制品取证。

**Interfaces** 消费已提交的 C、D、T01–T12、P、O、I、V01–V07 结果，与上节的独立、嵌入和客户端托管产品入口。

- [ ] 运行上述产品矩阵、每个平台 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc` 和原生 TUN、客户端集成。预期每个测试命令退出 0 且目标确实执行。验证 `ui_serves_html`、`ui_wildcard_serves_same_html`、`external_ui_serves_static_directory`，以及 age 的三个 CLI 用例。
- [ ] 可检查条件为两份平台清单、三类产品入口各有哈希、实际 TCP/UDP 与失败检查、客户端与 TUN 恢复输出。每个仍未验证的 OS、协议选项和需要的下游补丁有明确条目；GNU 必测项待验或失败时留在 V08。
- [ ] 审查测试证据与兼容文档。只暂存本项两份兼容文档，运行 `git commit -m "docs: record f4 gnu release acceptance evidence"`，记录 SHA 和 Mac 环境状态。

### V09 递增 Fork 维护号并核对制品

**Files** Modify `crates/meow-common/fork-revision.txt` 和 `docs/mihomo-api-compatibility.md` 的本次版本证据。

**Interfaces** `meow-common/build.rs` 读取 Cargo 基准 `0.30.0` 和维护号，CLI 与桥接版本取 `meow_common::FORK_VERSION`。控制器按现有格式返回 `{"version":"v0.30.0-f4"}` 中的版本字段。

- [ ] 用 V08 的真实制品验证一次版本断言，`assert_eq!(version, "0.30.0-f4")` 预期因当前 f3 失败。
- [ ] 仅将维护号由 `3` 改为 `4`。用 V08 对应构建命令在 Windows/Linux GNU 重新生成两种制品。直接构建时清除 `FLCLASH_ENGINE_VERSION` 和 `MEOW_VERSION_OVERRIDE`，客户端打包时比对实际覆盖值。保持 Cargo 官方版本 `0.30.0`。
- [ ] 分别运行 `meow --version`、`FlClashCore --version`、`cargo test --locked -p meow-api --test api_test version_endpoint -- --exact`，并向两台来宾上的新进程查询 `GET /version`。预期 CLI 与桥接包含 `0.30.0-f4`，控制器包含 `v0.30.0-f4`，Clash of Rust 管理的候选 Core 同版本。
- [ ] 对新版产物复跑 V08 的版本、UI、核心 TCP/UDP 与配置回归，并做总门槛检查。只暂存版本维护号与本次证据文件，运行 `git commit -m "chore(version): advance fork revision to f4"`。登记完整 SHA、剩余差异和各产品 SHA256。
