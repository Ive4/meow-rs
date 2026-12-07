# meow-rs 内核兼容与规则能力实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans in this session. Steps use checkbox syntax for tracking.

**Goal:** 在 meow-rs 中逐项完善 Go 兼容与可独立运行的小火箭功能，每项保留运行证据和本地提交。

**Architecture:** 用 meow-rs 的配置、路由、会话、转发和 REST API 完成功能验收。任务 1 和 2 保留原有验收记录。用户在任务 3 开始后将维护范围收窄到 meow-rs，任务 14 的客户端 Wi-Fi 场景随该范围调整移除。

**Tech Stack:** Rust、Tokio、Cargo、REST API、Windows x64 MSVC 和对应 TUN 目标平台。

**Spec:** [2026-12-06-flclash-rust-compatibility-design.md](../specs/2026-12-06-flclash-rust-compatibility-design.md) · [能力矩阵](../../flclash-rust-capability-matrix.md)。

## Global Constraints

- 用户批准方案 A，当前会话串行执行。每项先逼出预期失败，再通过功能及相关回归，处理评审发现，独立本地提交并记录 SHA，随后开始下一项。
- Go 行为以 mihomo v1.19.34、子模块 85f75210 为准。Rust 基线为 v0.30.0-f.2、fc3bc4db。保留其它工作区的编辑。
- 从 meow-rs 根目录运行 Core 命令。PowerShell 中 `$bridge = 'integrations/flclash/Cargo.toml'` 指向仓库内已有的适配层。Windows 按发布工作流初始化 MSVC x64 和仓库锁定的 Rust。原生依赖需要 libclang、NASM、CMake 和 Ninja 时在测试进程中设置对应路径。
- 每个新增测试名或测试文件在对应任务的第一步创建。正向用例使用固定版本的参考对端、本地夹具或已授权目标，报告实际退出状态和路径证据。不能把编译、解析、交叉构建或模拟误记为真实目标转发。
- 每项额外运行受影响的仓库 lint 和必过检查。因必要环境或功能测试不满足停在当项。通过证据按任务、命令、退出状态、Core 及平台、SHA 记录。代码变化仅提交本项范围。
- 透明代理 HTTP 改写、HTTPS 解密、脚本和 iOS 制品为已批准设计中的后续决策。实际以设计列明的支持入口及平台声明通过范围。

## Review Focus

- 并发 DNS 查询把另一连接的解析误当作本次结果。由任务 2 的同域并发对照测试锁定。
- UDP 会话重建后被旧会话的清理移除。由任务 4 的重建测试锁定。
- 监听候选端口被占用时破坏原代际。由任务 10 的保留旧连接测试锁定。
- 模块刷新无效时替换上一可用配置。由任务 13 的失败更新测试锁定。
- Map Local 越界以及多动作同时命中。由任务 16 的文件与优先级测试锁定。

---

## 任务与提交边界

### Task 1: WireGuard 出站

**Files:** integrations/flclash/Cargo.toml、integrations/flclash/Cargo.lock、integrations/flclash/tests/process_ipc.rs。复用 meow-listener 的 WireGuardListener 与 WireGuard 回归夹具。

**Interfaces:** Core IPC initClash、validateConfig、updateConfig、startListener；通过 mixed 入口转发 TCP 和 SOCKS5 UDP。

- [ ] **写失败用例。** 新增 core_process_forwards_wireguard_tcp_and_udp。对有效配置断言校验成功，并检查 TCP、UDP 各自的唯一载荷往返和 WireGuard 对端计数。提交错误密钥配置后再次发送，断言拒绝候选且原路由仍能转发。使用仅启用 WireGuard 入站的测试依赖，先查依赖图证明测试没有提前启用 meow-config/wireguard。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test process_ipc core_process_forwards_wireguard_tcp_and_udp -- --exact --nocapture`。失败必须发生在有效 WireGuard 配置被标成缺少构建特性。链接、环境和对端超时错误不算 RED。
- [ ] **实现。** 只在 FlClash Core 的 meow-config 依赖启用 wireguard，更新集成锁文件。测试夹具沿用现有 guard 和 loopback，使用独立的 peer tunnel 及其计数核实实际路由。
- [ ] **验证 GREEN 和回归。** 同一命令通过。再以 --test process_ipc --test methods_features --test engine_flow 运行集成回归，运行 cargo test -p meow-config --locked --features wireguard --test wireguard_config_test 及 cargo test -p meow-listener --locked --features listener-wireguard --test wireguard_listener。运行 cargo tree --manifest-path $bridge --locked -e features -i meow-config，确认生产清单启用 wireguard。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(flclash): enable WireGuard outbounds` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 2: 连接排查

**Files:** `crates/meow-common/src/conn_notes.rs`、`crates/meow-dns/src/resolver.rs`、`crates/meow-tunnel/src/tcp.rs`、`crates/meow-tunnel/src/statistics.rs`、`crates/meow-listener/src/http_proxy.rs`、`crates/meow-api/tests/api_test.rs`、`integrations/flclash/src/core.rs`。FlClashX 的 `rewrite/crates/core-adapter/src/records.rs`、`rewrite/crates/core-adapter/tests/record_actions.rs`、`rewrite/crates/contracts/src/records.rs`、`rewrite/ui/src/records/RecordsPage.tsx`、`rewrite/src-tauri/tests/app_flow/dns_records.rs` 和 `rewrite/ui/src/api/` 下的契约生成文件。

**Interfaces:** `GET /connections/{id}` 和 FlClash IPC 的 `getConnections`、`getRecentConnections` 提供单次尝试的 DNS、命中规则、策略、节点及失败阶段。FlClashX 的记录详情在缺少观测时显示未知。

- [ ] **写失败用例。** 新增 connection_diagnostic_trace 在 api_test 验证直连、代理、拒绝和拨号失败；并行解析同一域名时只显示该次连接的结果。应用测试断言详情可读取同一 Core 的记录且淘汰过期条目。
- [ ] **执行 RED。** `cargo test -p meow-api --locked --test api_test connection_diagnostic_trace`。基线详情缺关联的解析或失败阶段。
- [ ] **实现。** 沿现有连接注记关联一次尝试和终态。只采集运行路径产生的字段，维持有界保留及脱敏。按应用现有记录入口扩展视图。
- [ ] **验证 GREEN 和回归。** 同一命令通过。运行 meow-common、meow-dns、meow-listener 和 meow-tunnel 库回归。用本项正常构建的 `FLCLASH_TEST_CORE` 在 FlClashX rewrite 执行 `cargo test --locked -p flclash-tauri --test app_flow -- --ignored --test-threads=1 --skip windows_system_proxy_requires_opt_in_and_restores_wininet`。WinINet 系统代理接管用例只在专用 Windows QA 虚机运行。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(flclash): explain TCP connection routing` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 3: 规则试算

**Files:** `crates/meow-tunnel/src/tunnel.rs`、`crates/meow-tunnel/src/rule_ir.rs`、`crates/meow-common/src/rule.rs`、`crates/meow-rules/src/sub_rule.rs`、`crates/meow-api/src/routes.rs`、`crates/meow-api/tests/api_test.rs` 和 `docs/mihomo-api-compatibility.md`。

**Interfaces:** `POST /rules/preview` 接收目标、端口、协议和已知的 IP 或进程信息，返回命中规则、策略、当前组成员及仍需补充的元数据。

- [ ] **写失败用例。** 新增 rule_preview_matches_live_routing 和 rule_preview_preserves_fake_ip_routing。固定代际和元数据，对照正常路由。覆盖缺失进程、禁用规则、有效及过期的 fake-IP。试算后核对目标监听、规则计数和组选项。
- [ ] **执行 RED。** `cargo test -p meow-api --locked --test api_test rule_preview_matches_live_routing`。基线无试算响应，或无法提供规则和策略。
- [ ] **实现。** 复用运行时匹配器和路由快照，在需要补充元数据时返回字段名称。读取组状态时保持计数和选择状态不变。
- [ ] **验证 GREEN 和回归。** 同一命令、`cargo test --locked -p meow-api --test api_test`、`cargo test --locked -p meow-tunnel --lib --test route_inbound_tcp_test` 和 `cargo test --locked -p meow-common -p meow-rules --features ipnet/serde --lib` 通过。用 `cargo build --locked -p meow-app --bin meow` 构建独立程序，对照实际 REST 试算和 mixed 入口转发。本地轮询组的 `interval: 0` 使对照不受定时探测影响。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(api): preview routes without dialing` 并记录 `git rev-parse HEAD`。

### Task 4: UDP 连接可见性

**Files:** `crates/meow-tunnel/src/{udp,tunnel,statistics,tcp,rules_dialer}.rs`、`crates/meow-common/src/{conn,conn_notes}.rs`、`crates/meow-api/{src/routes.rs,tests/api_test.rs}`、`crates/meow-listener/{src/http_proxy.rs,src/vless_xudp.rs,tests/socks5_udp_associate.rs}`、`crates/meow-proxy/src/{direct.rs,dialer.rs,group/dialer_proxy.rs}` 和 REST API 文档。

**Interfaces:** 通过 `GET /connections` 的 HTTP 和 WebSocket 返回已有连接字段。关闭使用 `DELETE /connections/{id}` 或 `DELETE /connections`。

- [ ] **写失败用例。** 新增 udp_session_connection_lifecycle，用本地 UDP 回声验证会话 ID 和双向计数。断言关闭、过期和重载后旧会话消失，迟到清理不删同地址的新会话。验证连接列表和详情报告 UDP。
- [ ] **执行 RED。** `cargo test -p meow-api --locked --test api_test udp_session_connection_lifecycle`。基线 /connections 缺少对应会话。
- [ ] **实现。** 把登记、计数及关闭挂到现有 UDP 会话生成和撤销路径，清理以会话标识区分。复用 HTTP、WebSocket 和连接详情入口。
- [ ] **验证 GREEN 和回归。** 同一命令通过，运行 `meow-common`、`meow-tunnel`、`meow-api`、`meow-listener` 库测试，覆盖 SOCKS5 UDP、TCP HTTP 和默认发布配置中的 WireGuard、Shadowsocks、VLESS 入站回归。VLESS 用 `xudp_direct_nameserver_reply_rewrites_to_the_real_dial_peer` 锁定直连 DNS 改写时的 UDP 回包归属。用 `cargo build --locked -p meow-app --bin meow` 构建实际程序，经 SOCKS5 转发 UDP，核对 REST 列表、详情、WebSocket 和关闭后的重建。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(tunnel): track UDP connection lifecycle` 并记录 `git rev-parse HEAD`。

### Task 5: TUIC 出站

**Files:** `crates/meow-proxy/src/tuic.rs`、`crates/meow-proxy/src/tuic/`、`crates/meow-proxy/src/quic_tls.rs`、`crates/meow-proxy/src/hysteria2/tls.rs`、`crates/meow-proxy/src/dialer.rs`、`crates/meow-proxy/src/lib.rs`、`crates/meow-common/src/adapter_type.rs`、`crates/meow-config/src/proxy_parser.rs`、`crates/meow-app/tests/tuic_outbound.rs`、相关构建清单和出站文档。

**Interfaces:** 按 ProxyAdapter 的 TCP 与 UDP 拨号接口注册 type: tuic。

- [ ] **写失败用例。** 新增 tuic_outbound，验证 token v4 与 UUID/密码 v5，经独立固定版本对端 TCP 和 UDP 往返。验证错误鉴权、两种凭据冲突及 UDP relay 模式。
- [ ] **执行 RED。** 设置 `MEOW_TEST_MIHOMO_EXE` 为经校验的 v1.19.34 可执行文件，运行 `cargo test --locked -p meow-app --test tuic_outbound -- --include-ignored`。基线拒绝 `type: tuic`。
- [ ] **实现。** 对照固定 Go 解析器和 adapter/outbound/tuic.go 实现协商、认证及 relay，验证配置后注册适配器并将功能纳入 Core 构建。
- [ ] **验证 GREEN 和回归。** 同一命令通过。四组 v4/v5 与 native/quic 组合均经本地 SOCKS5 入站和 Go 参考服务传输 TCP 与 UDP。运行 `meow-config` 库测试、Hysteria2 单元与集成测试，核对 `meow-app` 默认和最小构建特性。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(proxy): support TUIC v4 and v5` 并记录 `git rev-parse HEAD`。

### Task 6: ShadowsocksR 出站

本项涉及 `crates/meow-proxy/src/shadowsocksr.rs`、`crates/meow-proxy/src/shadowsocksr/`、`crates/meow-common/src/adapter_type.rs`、`crates/meow-config/src/proxy_parser.rs`、`crates/meow-config/src/proxy_provider.rs`、`crates/meow-app/tests/shadowsocksr_outbound.rs`、出站测试夹具、构建清单和出站文档。

在 `meow -t` 和常规 YAML 启动路径注册 `type: ssr`，沿 `ProxyAdapter` 从混合入站转发 TCP、UDP。原有链接解码器生成相同的节点字段。

- [ ] **写失败用例。** 新增 shadowsocksr_outbound，用固定对端验证目标 cipher、protocol 和 obfs 样例的 TCP、UDP 功能；断言缺必填项、未知组合和错误凭据有确定失败。
- [ ] **执行 RED。** 用 `MEOW_TEST_SSR_REPO` 指定固定版本的 ShadowsocksR 源码，用 `MEOW_TEST_SSR_OPENSSL` 指定参考进程所需的 OpenSSL 库，再运行 `cargo test --locked -p meow-app --test shadowsocksr_outbound -- --include-ignored`。基线拒绝 `type: ssr`。
- [ ] **实现。** 核对 Go shadowsocksr.go 的字段、加密和传输组合。复用能等价的现有组件，明确校验配置和不兼容组合。
- [ ] **验证 GREEN 和回归。** 用同一命令验证六种协议和六种混淆的代表性组合。参考对端收到完整 TCP 流量和重复 UDP 数据报，显式认证字段和链式拨号可用，错误凭据无法到达回显服务。运行 `meow-config` 和 `meow-proxy` 库测试、Shadowsocks 独立对端测试和引用共用夹具的 TUIC 测试。核对默认构建、最小构建和锁文件。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(proxy): support ShadowsocksR outbounds` 并记录 `git rev-parse HEAD`。

### Task 7: Hysteria v1 出站

本项涉及 `crates/meow-proxy/src/hysteria.rs`、`crates/meow-proxy/src/hysteria/`、共用 QUIC 和 UDP 拨号传输、TUIC 调用方、出站类型、配置解析、真实对端用例和出站文档。

在常规 YAML 和 `meow -t` 注册 `type: hysteria`，沿 `ProxyAdapter` 提供 TCP 和 UDP。使用独立的 v1 配置字段和会话协议。

- [ ] **写失败用例。** 新增 hysteria_outbound，用固定 v1 对端和本地服务验证 TCP/UDP、auth 与 auth-str、速率、TLS 和混淆。错误认证和无效组合应拒绝。
- [ ] **执行 RED。** 将 `MEOW_TEST_HYSTERIA_V1_EXE` 指向校验过的官方 v1.3.5 二进制，再运行 `cargo test --locked -p meow-app --test hysteria_outbound -- --include-ignored`。基线拒绝 `type: hysteria`。
- [ ] **实现。** 实现 v1 的连接和会话边界，保留 Hysteria2 适配器与字段。
- [ ] **验证 GREEN 和回归。** 官方二进制验证 UDP、XPlus 和 `wechat-video` 下的 TCP、UDP、错误口令、未受信任的证书和错误指纹。将 `MEOW_TEST_HYSTERIA_V1_FRAGMENT_EXE` 指向下方构建的对端，同一命令验证 3,600 字节 UDP 的双向分片。运行 Hysteria2 的协议和配置回归，并复验调用共用 QUIC 传输的 TUIC v4/v5。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(proxy): support Hysteria v1 outbounds` 并记录 `git rev-parse HEAD`。

官方 v1.3.5 的旧 QUIC 发送逻辑会把超出路径包大小的数据报放入待发队列。Go mihomo v1.19.34 和 meow 都复现了 3,600 字节上传抵达本地服务、回包超时。分片测试对端使用官方 v1.3.5 的分片代码，将单条 QUIC 数据报限制为 1,100 字节。该补丁用于测试对端。

在 v1.3.5 源码的独立检出目录中把 `$patch` 设为测试补丁的绝对路径，再应用补丁并进入 `app` 目录用 Go 1.20.14 构建。Windows x64 的官方二进制 SHA-256 为 `1001bd4a83f6addac166bfdfc3e777f3b751bb397e11b5d8f1d6ec1c2dd44023`。[v1.3.5 源码](https://github.com/apernet/hysteria/tree/57c5164854d6cfe00bead730cce731da2babe406) · [测试补丁](../../../crates/meow-app/tests/fixtures/hysteria-v1-udp-budget.patch)

```powershell
git apply --unidiff-zero $patch
Set-Location app
$env:GOTOOLCHAIN = 'go1.20.14'
go build -mod=readonly -trimpath -ldflags '-X main.appVersion=v1.3.5-udp-test -X main.appCommit=57c5164854d6cfe00bead730cce731da2babe406' -o hysteria-v1-udp-test.exe ./cmd
```

设置 `MEOW_TEST_MIHOMO_EXE` 为 v1.19.34 对端，`MEOW_HYSTERIA_BIN` 为 v2.13.0 对端，并启用 `MIHOMO_REQUIRE_INTEGRATION_BINS=1`。预期以下回归通过。分别核对默认构建启用 `hysteria` 和最小构建停用 `hysteria`。

```text
cargo test --locked -p meow-app --test hysteria_outbound --test tuic_outbound -- --include-ignored
cargo test --locked -p meow-proxy --features hysteria2,tuic,hysteria,ipnet/serde --test hysteria2_integration --test hysteria2_bootstrap_reentry
cargo test --locked -p meow-common -p meow-config -p meow-proxy --features meow-config/hysteria,meow-config/ssr,meow-config/tuic,meow-proxy/hysteria,meow-proxy/ssr,meow-proxy/tuic --lib --test config_test --test yaml_boundary_test
cargo check --locked -p meow-app --no-default-features --features minimal --bin meow
cargo check --locked -p meow-app --no-default-features --features hysteria,listener-mixed --bin meow
```

### Task 8: SSH 出站

本项涉及 `crates/meow-proxy/src/ssh.rs`、出站类型及构建开关、配置解析与来源校验、`crates/meow-app/tests/ssh_outbound.rs`、Go 对端夹具和迁移指南。

**Interfaces:** 注册 type: ssh，通过 ProxyAdapter 建立 direct-tcpip，报告 UDP 不可用。

- [ ] **写失败用例。** 用 `meow -t` 和真实转发验证密码、加密私钥、主机密钥列表和算法选择。检查错误凭据、密钥或算法无法建立转发。将本地监听器显式绑定到 SSH，验证 UDP 在该入口被拒绝。
- [ ] **执行 RED。** 构建下述本地对端，执行 `cargo test --locked -p meow-app --test ssh_outbound -- --include-ignored`。基线拒绝 `type: ssh`。
- [ ] **实现。** 复用配置加载、TCP 拨号和路径校验入口。每个出站复用已认证的 SSH 会话，在同一连接上建立独立的 `direct-tcpip` 通道。未配置主机密钥时在校验日志中提示，并采用 Go 基线的信任行为。
- [ ] **验证 GREEN 和回归。** 同一命令通过。运行配置、代理和订阅回归，并检查默认、最小和仅启用 SSH 的构建。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(proxy): support SSH outbounds` 并记录 `git rev-parse HEAD`。

在 [SSH 测试夹具目录](../../../crates/meow-app/tests/fixtures/ssh) 执行 `go build -mod=readonly -trimpath -o ssh-loopback.exe .`，将 `MEOW_TEST_SSH_PEER_EXE` 设为生成文件的绝对路径。夹具绑定 IPv4 回环，使用 Go 基线同版本的 `github.com/metacubex/ssh v0.1.0`。

```text
cargo test --locked -p meow-app --test ssh_outbound --test subscription_refresh_test -- --include-ignored
cargo test --locked -p meow-common -p meow-config -p meow-proxy --features meow-config/ssh,meow-config/hysteria,meow-config/ssr,meow-config/tuic,meow-proxy/ssh,meow-proxy/hysteria,meow-proxy/ssr,meow-proxy/tuic --lib --test config_test --test yaml_boundary_test
cargo check --locked -p meow-app --no-default-features --features minimal --bin meow
cargo check --locked -p meow-app --no-default-features --features ssh,listener-mixed --bin meow
```

### Task 9: Mieru 出站

本项涉及 `crates/meow-proxy/src/mieru.rs` 和协议模块、出站类型、配置解析、Rust 仓库内的 Mieru 链接解码、真实对端用例和出站文档。

**Interfaces:** 按 ProxyAdapter 注册 type: mieru 并承接 profile-codec 的 Mieru 链接字段。

- [ ] **写失败用例。** 使用本地 v3.39.0 对端验证两种传输下的 TCP 回显、310 和 3,600 字节 UDP 回显、端口范围、TCP 会话复用和两种握手模式。验证非法配置和错误口令。调用运行时的会话复位入口，核对旧承载关闭和新承载拨号。
- [ ] **执行 RED。** `cargo test --locked -p meow-app --test mieru_outbound -- --include-ignored`。基线拒绝 `type: mieru`。在链接用例检查端口范围生成的配置只含一项端口字段。
- [ ] **实现。** 复用出站注册和 TCP、UDP 拨号入口。实现 v3.39.0 会话格式、流量转发、确认、重组和重传，并让端口范围链接只生成 `port-range`。自定义 `traffic-pattern` 返回配置错误。
- [ ] **验证 GREEN 和回归。** 运行同一真实对端用例，并复验配置、代理、链接解码和默认、最小、仅 Mieru 三种构建。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(proxy): support Mieru outbounds` 并记录 `git rev-parse HEAD`。

在 [Mieru 测试夹具目录](../../../crates/meow-app/tests/fixtures/mieru) 用 `go build -mod=readonly -trimpath -o mieru-loopback.exe .` 构建对端，将 `MEOW_TEST_MIERU_PEER_EXE` 设为生成文件的绝对路径。对端绑定回环并使用 Go 基线的 `github.com/enfein/mieru/v3 v3.39.0`。

```text
cargo test --locked -p meow-app --test mieru_outbound -- --include-ignored
cargo test --locked --manifest-path integrations/flclash/Cargo.toml -p flclash-profile-codec
cargo test --locked -p meow-common -p meow-config -p meow-proxy --features meow-config/mieru,meow-config/ssh,meow-config/hysteria,meow-config/ssr,meow-config/tuic,meow-proxy/mieru,meow-proxy/ssh,meow-proxy/hysteria,meow-proxy/ssr,meow-proxy/tuic --lib --test config_test --test yaml_boundary_test
cargo check --locked -p meow-app --no-default-features --features minimal --bin meow
cargo check --locked -p meow-app --no-default-features --features mieru,listener-mixed --bin meow
```

### Task 10: 监听配置热更新

**Files:** `crates/meow-api/src/{lib,routes,tcp_listeners}.rs`、`crates/meow-api/tests/api_test.rs`、`crates/meow-app/src/main.rs`、`crates/meow-app/tests/listener_reload.rs`、`crates/meow-listener/src/{mixed,task_scope}.rs`、`crates/meow-config/src/lib.rs`、API 与 CLI 的 Cargo 特性声明及 API 兼容文档。

**Interfaces:** 独立 `meow` 的 `PUT /configs` 更新 mixed、HTTP、SOCKS5 入站，包括端口简写、绑定地址和命名监听选项。`GET /listeners` 报告实际活动端点。`PATCH /configs` 维持既有接口约定。

- [ ] **写失败用例。** 用实际 `meow` 验证只改监听时旧连接继续、新端口接收流量、临时端口复用和同端口处理策略切换。占用候选端口，检查部分绑定回收和旧配置保留。全量切换仍关闭已有连接。
- [ ] **执行 RED。** `cargo test --locked -p meow-app --test listener_reload hot_reload_listener_preserves_existing_stream`。基线在成功响应后中断原有回显流。
- [ ] **实现。** 在同一配置提交中发布预先绑定的候选，在关闭旧接收端后保留它已经接入的会话。发生绑定冲突时返回 409，保留已提交文档与活动监听。需要先关闭旧套接字的重叠绑定、共享入站认证与 ACL、嗅探、入站 TCP keepalive、TProxy、服务器协议和命名 TUN 的变更在重启时应用。
- [ ] **验证 GREEN 和回归。** 运行 `cargo test --locked -p meow-app --test listener_reload` 和 `cargo test --locked -p meow-api --features listener-mixed --test api_test`。确认独立进程的热更新、全量切换、启动绑定失败隔离，以及 API 运行时的退出清理用例通过。运行受影响的 TCP、SOCKS5 UDP、HTTP 和编译特性回归。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(core): replace listeners transactionally` 并记录 `git rev-parse HEAD`。

### Task 11: GeoData 热替换

**Files:** `crates/meow-config/src/{geodata,rule_provider}.rs`、`crates/meow-config/Cargo.toml`、`crates/meow-api/src/routes.rs`、`crates/meow-api/tests/api_test.rs`、`crates/meow-app/src/geodata_fetch.rs`、`crates/meow-tunnel/src/{tunnel,tcp,udp}.rs`、使用同一快照的 HTTP、SOCKS5 UDP、TProxy、TUN、WireGuard、VLESS、AnyTLS 和 SS 入站，以及 API 兼容文档。

**Interfaces:** `POST /configs/geo` 使用已提交配置的 URL 和出站策略。只刷新已引用的 GeoIP Country、ASN 和 GeoSite。成功返回 204，候选构建或文件安装失败时返回 500。规则匹配和 DNS 策略使用本次发布的同一代数据。

- [ ] **写失败用例。** 新增 `geodata_replacement_keeps_committed_generation`，通过本地 HTTP 数据源验证规则、classical 提供器与 DNS。覆盖损坏数据、缺失类别、HTTP 失败、下载期间读取及跨更新持有历史快照。
- [ ] **执行 RED。** `cargo test -p meow-api --locked --test api_test geodata_replacement_keeps_committed_generation`。旧数据可查询，更新请求在基线上返回 404。
- [ ] **实现。** 校验临时文件并构建候选规则和 DNS。文件安装失败时回滚已替换的文件。发布时保留现有代理和选择状态。手动与定时任务共用配置修改锁，定时任务保留原来的调度和失败处理。Classical 提供器使用已配置的文件、内联内容或 HTTP 缓存。
- [ ] **验证 GREEN 和回归。** 运行目标 API 用例、`cargo test --locked -p meow-config --lib geodata` 与配置、转发和 DNS 回归。使用真实 `meow` 和本地 HTTP 数据源验证 Country MMDB、ASN MMDB、GeoSite、UDP DNS、错误数据回滚与后续全量重载。官方测试 MMDB 来源固定在 MaxMind-DB 的 `a48de898b69694c7d177c8918d98df91912338fc`。 [MaxMind 测试数据](https://github.com/maxmind/MaxMind-DB/tree/a48de898b69694c7d177c8918d98df91912338fc/test-data)
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(api): replace geodata without restarting` 并记录 `git rev-parse HEAD`。

### Task 12: Shadowrocket 配置导入

**Files:** `crates/meow-config/src/shadowrocket.rs`、`crates/meow-config/src/lib.rs`、`crates/meow-app/Cargo.toml`、`crates/meow-app/src/main.rs`、`website/guide/cli.md` 和 `crates/meow-app/tests/shadowrocket_profile_import.rs`。

**Interfaces:** `meow import-shadowrocket <source> [--format json|yaml]` 从 `.conf` 预览转换结果，输出 Clash YAML 和带源行列的不可转换项。通过现有配置校验及应用入口验证转换结果。

- [ ] **写失败用例。** 新增 shadowrocket_profile_import，覆盖设计列出的五种节点、三种策略组、规则及 Hosts。断言顺序、非法值、未解决引用、取消和保留当前配置。选用连接到本地服务的样例验证正常转发。
- [ ] **执行 RED。** `cargo test --locked -p meow-app --test shadowrocket_profile_import`。基线无法预览 `.conf`。
- [ ] **实现。** 解析分段并保留顺序，复用节点和规则校验，在输出中标明阻止转换的问题。
- [ ] **验证 GREEN 和回归。** 运行导入用例、`cargo test --locked -p meow-app --test listener_reload --test offline_config_test`、`cargo test --locked -p meow-config --lib --test config_test --test yaml_boundary_test`、minimal 构建检查、Clippy 和格式检查。实际 `meow` 通过 `-t` 与 `PUT /configs` 验证转换输出、本地 Shadowsocks 和 Hosts 转发、失败与取消后保留现行配置。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(config): import Shadowrocket profiles` 并记录 `git rev-parse HEAD`。

### Task 13: 配置模块

**Files:** `crates/meow-config/src/{raw,profile_modules,lib,dns_parser,rule_parser,geodata}.rs`、`crates/meow-api/src/routes.rs`、`crates/meow-api/tests/api_test.rs`、`crates/meow-app/src/main.rs`、配置和 API 指南。

**Interfaces:** `profile-modules` 可分别启停规则与 DNS 覆盖。`POST /configs/modules/preview` 接收 base64 YAML 并返回有序合并的值。`PUT /configs` 校验并提交新代际，`POST /api/config/save` 按现有约定保存模块与基础配置。

- [ ] **写失败用例。** 新增 `profile_modules_keep_last_good_revision`，覆盖规则前置、同键 DNS 与 Hosts 优先级、列表替换、独立启停和重新保存。验证预览与生效一致，拒绝损坏规则、未知目标、坏 DNS、重复名称和 DNS 监听冲突时保留前一代际。
- [ ] **执行 RED。** `cargo test --locked -p meow-api --features listener-mixed --test api_test profile_modules_keep_last_good_revision`。基线的预览返回 404。
- [ ] **实现。** 预览、启动、运行时重建和 GeoData 刷新复用有序合并。基础配置与模块声明可分别保存。运行时规则索引可定位基础规则，模块规则在其模块中编辑。
- [ ] **验证 GREEN 和回归。** 运行目标用例、API 与配置回归、`cargo test --locked -p meow-app --test shadowrocket_profile_import --test listener_reload --test offline_config_test`、minimal 构建检查、Clippy 和格式检查。用真实 `meow` 验证 SOCKS、DNS、无效更新、保存及重启。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(config): compose and update profile modules` 并记录 `git rev-parse HEAD`。

### Task 14: Wi-Fi 场景

用户将维护范围收窄到 meow-rs 后移除此项。保留任务编号供历史追踪。任务 13 通过门槛后直接开始任务 15。

### Task 15: URL 重写

**Files:** `crates/meow-common/src/http_action.rs`、`crates/meow-config/src/{raw,lib,http_actions,proxy_parser}.rs`、`crates/meow-tunnel/src/tunnel.rs`、`crates/meow-listener/src/http_proxy.rs` 和 `tests/http_proxy_strict.rs`、meow 与仓库内 Core 启动入口、API 配置事务、两个锁文件及配置指南。

**Interfaces:** `http-actions` 以正则匹配显式 HTTP 和 mixed 入口的完整明文 URL。第一条命中的 `redirect` 返回配置的状态和固定 `Location`。使用 `meow -t` 和 `PUT /configs` 校验新规则表。

- [ ] **写失败用例并执行 RED。** 用已有实际 `meow` 在回环 HTTP 源站验证。命中请求在基线上返回源站的 200 与正文，预期为 307 重定向。
- [ ] **实现。** 在 HTTP 头校验和代理认证之后匹配，提交前预编译规则与响应头。HTTP 和 mixed 共用同一张表。
- [ ] **验证 GREEN 和回归。** `cargo test --locked -p meow-listener --features listener-http,listener-mixed --test http_proxy_strict --test http_connect --test http_single_request --test mixed_dispatch`。目标用例检查状态、Location、匹配顺序、未命中转发和 CONNECT。用实际 `meow` 复测两种入口、配置热更新及无效配置回滚，再运行配置、API 和构建回归。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(listener): redirect explicit HTTP requests` 并记录 `git rev-parse HEAD`。

### Task 16: Map Local

**Files:** `crates/meow-config/src/{raw,http_actions,safe_path,lib}.rs`、`crates/meow-common/src/http_action.rs`、`crates/meow-listener/src/http_proxy.rs` 与 `tests/http_proxy_strict.rs`、控制器配置事务、锁文件及配置指南。

**Interfaces:** 同一张 `http-actions` 表接收 `map-local`。每条动作提供文件或固定正文，按表中先后与重定向一同匹配。文件在配置校验时限制在 Core home 并读成待发布内容。

- [ ] **写失败用例并执行 RED。** `cargo test --locked -p meow-listener --features listener-http,listener-mixed --test http_proxy_strict http_map_local_first_match`。基线不识别 `map-local`。
- [ ] **实现。** 复用安全路径和有界读取。候选预先生成状态、头和响应内容，命中后返回字节。HEAD 返回相应的响应头。
- [ ] **验证 GREEN 和回归。** 检查正文、状态、重叠顺序、缺文件、越界、正常转发及无效更新回滚。用实际 `meow` 在端口更新时验证文件内容一起发布。运行 HTTP、配置、API 和应用回归及构建检查。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(listener): map HTTP requests to local responses` 并记录 `git rev-parse HEAD`。

### Task 17: Windows TUN

**Files:** `integrations/flclash/tests/process_ipc.rs`、`integrations/flclash/tests/support/windows_tun.rs` 和 `docs/tun.md`。设备、DNS 与路由的实现沿用 `crates/meow-listener/src/tun/` 和 `integrations/flclash/src/tun_routes.rs`，基线出现差异时修改对应实现。

**Interfaces:** 复用 FlClash Core Windows TUN 启动、路由白名单与恢复入口。

- [ ] **编写验收用例。** 在现有进程 IPC 测试中添加 `windows_tun_routes_and_restore`，使用真实 Core 验证 TCP、UDP、DNS、LAN 排除、停止和启动失败回滚。
- [ ] **验证基线。** 在隔离的 Windows x64 来宾运行 `cargo test --manifest-path $bridge --locked --test process_ipc -- windows_tun_routes_and_restore --ignored --nocapture --test-threads 1`。记录实际配置或恢复差异，已有行为通过时保留运行证据。
- [ ] **处理差异。** 依据实测修正设备、路由绑定和失败清理问题。基线通过时提交可复验的测试并记录剩余兼容差异。
- [ ] **验证 GREEN 和回归。** 同一命令和现有 tun_routes 通过；在目标 Windows 按 docs/tun.md 的原生入口验收，分别记录 ARM64 构建或运行证据。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 Windows Wintun 验收与文档并记录 `git rev-parse HEAD`。

### Task 18: macOS TUN

**Files:** crates/meow-listener/src/tun/device.rs、route.rs、outbound_binding.rs、integrations/flclash/src/tun_routes.rs。

**Interfaces:** 通过现有 macOS utun 路径接管流量，保留接口及路由归属。

- [ ] **写失败用例。** 新增 macos_tun_route_ownership 保护现有配置和停止清理行为。原生 macOS 验证路由、排除、流量和恢复，Intel 与 Apple silicon 分开记录。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test tun_routes macos_tun_route_ownership`。基线复现经确认的 macOS 差异。
- [ ] **实现。** 只更新 macOS 实际接口绑定、路由启动和恢复边界，并精确记录剩余差异。
- [ ] **验证 GREEN 和回归。** 同一命令、tun_routes 回归和 macOS 原生 docs/tun.md 对应验证通过。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `fix(tun): align macOS tunnel route ownership` 并记录 `git rev-parse HEAD`。

### Task 19: Linux TUN

**Files:** `integrations/flclash/tests/tun_routes.rs`、`integrations/flclash/tests/support/linux_tun.rs`、`integrations/flclash/tests/support/run_linux_tun.sh`、`docs/tun.md`。若基线复现运行时缺口，修正 Linux TUN 或 Core 适配层中对应的代码。

**Interfaces:** 现有 Linux TUN 配置支持系统栈及 lwIP，记录与 Go 特殊栈的映射。

- [ ] **写失败用例。** 新增 linux_tun_route_compatibility，使用具备 TUN 权限的隔离环境验证规则分流、DNS、包含和排除、失败恢复，并分别验证两种仍支持的栈。
- [ ] **运行基线。** `cargo +1.100.1 test --manifest-path $bridge --locked --test tun_routes --no-run`。在隔离 Linux 来宾内以 root 调用 `bash integrations/flclash/tests/support/run_linux_tun.sh <Cargo 输出的测试程序路径>`。对失败追查到测试夹具或运行时的具体原因。
- [ ] **实现。** 修正实测确认的运行时问题，记录 Go 栈名称到 Rust 实现的映射及差异。
- [ ] **验证和回归。** 原生用例、Core 的 `tun_routes`、`methods_contract`、`process_ipc` 及 TUN 配置、路由和 socket 绑定回归通过。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交并记录 `git rev-parse HEAD`。

### Task 20: Android TUN

**Files:** `integrations/flclash/src/mobile.rs`、`integrations/flclash/src/mobile_tun.rs`、`integrations/flclash/tests/mobile_contract.rs`、`integrations/flclash/tests/support/android_vpn/`、`docs/flclash-core.md`。

**Interfaces:** 通过现有 JNI 配置、socket protect、VPN fd 和停止命令验证 Core。

- [ ] **写失败用例。** 新增 android_tun_fd_and_protection；目标设备覆盖授权、出站保护、传输、fd 转移、重启或停止。用测试专用握手材料。
- [ ] **执行 RED。** `cargo +1.100.1 test --manifest-path $bridge --locked --test mobile_contract android_tun_fd_and_protection`。用独立 Android VPN 夹具加载同一基线的发布版 Core，复现无效替换对当前会话的影响。
- [ ] **实现。** 在退出现有 TUN 前注册新的 fd，并在两个代际的收发任务之间切换出站保护回调。
- [ ] **验证 GREEN 和回归。** 运行目标测试和 `mobile_contract`、`mobile_packets`、`mobile_procfs`、`mobile_ohos`、`tun_routes`、`methods_contract`。在 Android x86_64 环境中使用发布构建，验证授权、TCP 和 UDP 保护、停止和重启，记录运行结果及构建 ABI。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `fix(flclash): align Android TUN lifecycle` 并记录 `git rev-parse HEAD`。

### Task 21: HarmonyOS TUN

**Files:** `integrations/flclash/src/ohos.rs`、`integrations/flclash/src/mobile_tun.rs`、`integrations/flclash/tests/mobile_contract.rs`。目标机用独立 C ABI 测试夹具调用仓库内已有入口。

**Interfaces:** 通过现有 C ABI 验证 VPN 授权、fd 与出站豁免。

- [ ] **写失败用例。** 新增 harmony_tun_restores_and_protects；目标环境覆盖转发、排除、fd 生命周期、重启和停止恢复。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test mobile_contract harmony_tun_restores_and_protects`。基线契约或真实目标已确认的行为不符。
- [ ] **实现。** 按现有 C ABI 和 socket 生命周期适配已确认的差异，保存每个目标的可检查证据。
- [ ] **验证 GREEN 和回归。** 同一命令及移动端契约绿色，记录 HarmonyOS 目标构建、设备授权和数据路径证据。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `fix(flclash): align HarmonyOS TUN lifecycle` 并记录 `git rev-parse HEAD`。
