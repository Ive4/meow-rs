# FlClashX Rust Core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans in this session. Steps use checkbox syntax for tracking.

**Goal:** 按已批准的设计完成 Go 兼容和小火箭功能，每个行为都有可运行的验收和独立提交。

**Architecture:** meow-rs 负责配置、路由、会话和转发，FlClash Core 适配宿主入口。仅在存在客户端职责时使用 FlClashX 重写端。跨仓任务用同一候选 Core 证明正常入口行为。

**Tech Stack:** Rust、Tokio、Cargo、FlClash IPC、Tauri、Windows x64 MSVC 和对应 TUN 目标平台。

**Spec:** [2026-12-06-flclash-rust-compatibility-design.md](../specs/2026-12-06-flclash-rust-compatibility-design.md) · [能力矩阵](../../flclash-rust-capability-matrix.md)。

## Global Constraints

- 用户批准方案 A，当前会话串行执行。每项先逼出预期失败，再通过功能及相关回归，处理评审发现，独立本地提交并记录 SHA，随后开始下一项。
- Go 行为以 mihomo v1.19.34、子模块 85f75210 为准。Rust 基线为 v0.30.0-f.2、fc3bc4db。保留其它工作区的编辑，改客户端时隔离 FlClashX 工作树。
- Core 命令从 meow-rs 根运行。PowerShell 中 `$bridge = 'integrations/flclash/Cargo.toml'`。Windows 按发布工作流进入 MSVC x64 环境并使用仓库锁定 Rust，验证 libclang、NASM、CMake 和 Ninja 在测试进程中可用。客户端命令从 FlClashX 的 rewrite 工作区运行并将 FLCLASH_TEST_CORE 指向同一候选制品。
- 每个新增测试名或测试文件在对应任务的第一步创建。正向用例使用固定版本的参考对端、本地夹具或已授权目标，报告实际退出状态和路径证据。不能把编译、解析、交叉构建或模拟误记为真实目标转发。
- 每项额外运行受影响的仓库 lint 和必过检查。跨仓项两个仓库分别提交。因环境或测试不满足停在当项。通过证据按任务、命令、退出状态、Core 及平台、SHA 记录。代码变化仅提交本项范围。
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

**Files:** crates/meow-tunnel/src/tunnel.rs、rule_ir.rs、crates/meow-api/src/routes.rs；FlClashX rewrite/crates/core-adapter/src/rpc.rs、rewrite/src-tauri/src/commands.rs、rewrite/ui/src/profiles/ProfileRulesForm.tsx。

**Interfaces:** 新增 POST /rules/preview，输入 host、port、network、可选 process 字段，返回 rule、policy、missingMetadata。FlClash 通过相同 Core 匹配入口调用。

- [ ] **写失败用例。** 新增 rule_preview_matches_live_routing。固定代际和元数据，对照正常路由；缺失的进程元数据返回 missingMetadata。目标套接字保持无入站、两次快照的命中计数与组选项相同。
- [ ] **执行 RED。** `cargo test -p meow-api --locked --test api_test rule_preview_matches_live_routing`。基线无试算响应，或无法提供规则和策略。
- [ ] **实现。** 复用 resolve_proxy_inner_on 和既有规则代际，保持记账关闭并读取当前组状态。增补应用规则入口及类型检查。
- [ ] **验证 GREEN 和回归。** 同一命令通过；运行 meow-tunnel 的 route_inbound_tcp_test 与 FlClashX app_flow 规则用例，包含旧 Core 的能力缺失行为。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(flclash): preview routes without dialing` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 4: UDP 连接可见性

**Files:** crates/meow-tunnel/src/tunnel.rs、statistics.rs、crates/meow-api/src/routes.rs；FlClashX rewrite/crates/core-adapter/src/records.rs、rewrite/crates/contracts/src/records.rs、rewrite/ui/src/records/RecordsPage.tsx。

**Interfaces:** 扩展 /connections 的现有连接标识、network、链路和流量字段，关闭仍使用 DELETE /connections/{id}。

- [ ] **写失败用例。** 新增 udp_session_connection_lifecycle，用本地 UDP 回声验证会话 ID、双向计数。断言关闭、过期和重载后旧会话消失，迟到清理不删同地址的新会话。应用显示 udp 网络类型及排查详情。
- [ ] **执行 RED。** `cargo test -p meow-api --locked --test api_test udp_session_connection_lifecycle`。基线 /connections 缺少对应会话。
- [ ] **实现。** 把登记、计数及关闭挂到现有 UDP 会话生成和撤销路径，清理以会话标识区分。复用 HTTP、WebSocket 和客户端记录入口。
- [ ] **验证 GREEN 和回归。** 同一命令通过；运行 meow-tunnel 单元和 API 连接回归，使用实际 Core 跑 FlClashX app_flow。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(flclash): track UDP connection lifecycle` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 5: TUIC 出站

**Files:** crates/meow-proxy/src/tuic.rs、crates/meow-proxy/Cargo.toml、crates/meow-config/src/proxy_parser.rs、integrations/flclash/tests/tuic_outbound.rs。

**Interfaces:** 按 ProxyAdapter 的 TCP 与 UDP 拨号接口注册 type: tuic。

- [ ] **写失败用例。** 新增 tuic_outbound，验证 token v4 与 UUID/密码 v5，经独立固定版本对端 TCP 和 UDP 往返。验证错误鉴权、两种凭据冲突及 UDP relay 模式。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test tuic_outbound`。基线拒绝 type: tuic。
- [ ] **实现。** 对照固定 Go 解析器和 adapter/outbound/tuic.go 实现协商、认证及 relay，验证配置后注册适配器并将功能纳入 Core 构建。
- [ ] **验证 GREEN 和回归。** 同一命令通过；运行 meow-config 单元及相邻 QUIC 出站回归，核对发布构建特性。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(proxy): support TUIC v4 and v5` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 6: ShadowsocksR 出站

**Files:** crates/meow-proxy/src/shadowsocksr.rs、crates/meow-proxy/Cargo.toml、crates/meow-config/src/proxy_parser.rs、integrations/flclash/tests/shadowsocksr_outbound.rs。

**Interfaces:** 沿 ProxyAdapter 注册 type: ssr，现有 SSR 分享链接映射到同一节点字段。

- [ ] **写失败用例。** 新增 shadowsocksr_outbound，用固定对端验证目标 cipher、protocol 和 obfs 样例的 TCP、UDP 功能；断言缺必填项、未知组合和错误凭据有确定失败。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test shadowsocksr_outbound`。基线拒绝 type: ssr。
- [ ] **实现。** 核对 Go shadowsocksr.go 的字段、加密和传输组合。复用能等价的现有组件，明确校验配置和不兼容组合。
- [ ] **验证 GREEN 和回归。** 同一命令通过；运行 meow-config 单元与既有 Shadowsocks 测试，核查锁文件。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(proxy): support ShadowsocksR outbounds` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 7: Hysteria v1 出站

**Files:** crates/meow-proxy/src/hysteria.rs、crates/meow-proxy/Cargo.toml、crates/meow-config/src/proxy_parser.rs、integrations/flclash/tests/hysteria_outbound.rs。

**Interfaces:** 独立注册 type: hysteria，通过 ProxyAdapter 提供 TCP 和 UDP。

- [ ] **写失败用例。** 新增 hysteria_outbound，用固定 v1 对端和本地服务验证 TCP/UDP、auth 与 auth-str、速率、TLS 和混淆。错误认证和无效组合应拒绝。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test hysteria_outbound`。基线拒绝 type: hysteria。
- [ ] **实现。** 实现 v1 的连接和会话边界，保留 Hysteria2 适配器与字段。
- [ ] **验证 GREEN 和回归。** 同一命令通过；运行 Hysteria2 现有协议及配置回归。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(proxy): support Hysteria v1 outbounds` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 8: SSH 出站

**Files:** crates/meow-proxy/src/ssh.rs、crates/meow-proxy/Cargo.toml、crates/meow-config/src/proxy_parser.rs、integrations/flclash/tests/ssh_outbound.rs。

**Interfaces:** 注册 type: ssh，通过 ProxyAdapter 建立 direct-tcpip，报告 UDP 不可用。

- [ ] **写失败用例。** 新增 ssh_outbound，验证密码、私钥及口令、固定正确和错误的 host-key、无 host-key 时的校验提示、错误认证以及 UDP 不回退为直连。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test ssh_outbound`。基线拒绝 type: ssh。
- [ ] **实现。** 在统一解析入口复用配置验证和授权语义，遵循设计已批准的 Go 主机身份缺省行为。
- [ ] **验证 GREEN 和回归。** 同一命令通过；运行 meow-config 单元和锁定 Core 构建。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(proxy): support SSH outbounds` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 9: Mieru 出站

**Files:** crates/meow-proxy/src/mieru.rs、crates/meow-proxy/Cargo.toml、crates/meow-config/src/proxy_parser.rs、integrations/flclash/tests/mieru_outbound.rs。

**Interfaces:** 按 ProxyAdapter 注册 type: mieru 并承接 profile-codec 的 Mieru 链接字段。

- [ ] **写失败用例。** 新增 mieru_outbound，用固定对端验证 Go 基线可用传输、端口范围、TCP、启用时 UDP、复用和握手选项。覆盖非法传输和鉴权失败。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test mieru_outbound`。基线拒绝 type: mieru。
- [ ] **实现。** 实现适配器和字段校验，通过已有统一注册入口连接路由。
- [ ] **验证 GREEN 和回归。** 同一命令通过；运行 meow-config 单元与 links 的默认行为回归。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(proxy): support Mieru outbounds` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 10: 监听配置热更新

**Files:** crates/meow-api/src/routes.rs、crates/meow-listener/src/task_scope.rs、integrations/flclash/src/engine.rs、integrations/flclash/tests/engine_flow.rs。

**Interfaces:** 保留 PUT /configs 和 FlClash updateConfig 的现有响应及全量切换语义。

- [ ] **写失败用例。** 新增 hot_reload_listener_preserves_existing_stream，验证只改监听时旧连接继续、新连接进新代际、端口冲突保留旧入口、退出完成清理；分类验证不可迁移设置需重启。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test engine_flow hot_reload_listener_preserves_existing_stream`。基线监听设置没有按本项语义切换。
- [ ] **实现。** 在同一代际提交可绑定候选，随后关闭旧接收端；错误保留旧代际，已接受流按已批准生命周期结束。把同类断言放在独立 PUT /configs 测试。
- [ ] **验证 GREEN 和回归。** 同一命令通过，并执行 cargo test -p meow-api --locked --test api_test hot_reload_listener_preserves_existing_stream 与既有配置 reload 回归。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(core): replace listeners transactionally` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 11: GeoData 热替换

**Files:** crates/meow-config/src/geodata.rs、crates/meow-api/src/routes.rs、crates/meow-tunnel/src/tunnel.rs、crates/meow-api/tests/api_test.rs。

**Interfaces:** POST /configs/geo 提交可校验的候选 GeoData 代际，并给出成功或保留上一代际的状态。

- [ ] **写失败用例。** 新增 geodata_replacement_keeps_committed_generation，验证本地 fixture 改变规则和 DNS 观察结果，损坏数据、下载失败、并发读取均遵循旧或新完整代际。
- [ ] **执行 RED。** `cargo test -p meow-api --locked --test api_test geodata_replacement_keeps_committed_generation`。基线无可用的热替换端点或旧结果不变。
- [ ] **实现。** 校验所有引用后同步发布 GeoData 与规则、DNS 视图，沿用配置事务和回滚路径。
- [ ] **验证 GREEN 和回归。** 同一命令通过；运行 meow-config GeoData 与 meow-api 配置回归。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(api): replace geodata without restarting` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 12: Shadowrocket 配置导入

**Files:** integrations/flclash/profile-codec/src/shadowrocket.rs、integrations/flclash/src/core.rs；FlClashX rewrite/crates/config-data/src/profiles.rs、rewrite/ui/src/profiles/ImportPage.tsx、ProfilePreviewSheet.tsx、rewrite/src-tauri/tests/app_flow.rs。

**Interfaces:** 新增预览转换，输入 .conf 文本，返回 Clash YAML 和带源行列的不可转换项；原有校验和应用入口最终提交。

- [ ] **写失败用例。** 新增 shadowrocket_profile_import，覆盖设计列出的五种节点、三种策略组、规则及 Hosts。断言顺序、非法值、未解决引用、取消和保留当前配置。选用连接到本地服务的样例验证正常转发。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test shadowrocket_profile_import`。基线无法预览 .conf。
- [ ] **实现。** 在 profile-codec 中解析分段和保留顺序，复用节点校验并预览差异。FlClashX 在应用前明确展示阻止转换的问题。
- [ ] **验证 GREEN 和回归。** 同一命令通过；运行 profile-codec、FlClashX config-data 和真实 Core app_flow 导入用例。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(flclash): import Shadowrocket profiles` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 13: 配置模块

**Files:** integrations/flclash/src/fusion.rs、integrations/flclash/src/core.rs；FlClashX rewrite/crates/config-data/src/profiles.rs、rewrite/crates/contracts/src/config.rs、rewrite/ui/src/profiles/ProfilesPage.tsx。

**Interfaces:** 在现有配置预览及生效请求中携带有序模块及启用标识，共用合并输出。

- [ ] **写失败用例。** 新增 profile_modules_keep_last_good_revision。验证模块前置规则、列表首项优先、DNS 同键覆盖与整字段替换；断言预览等于生效，失效更新后保留上一代际。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test profile_modules_keep_last_good_revision`。基线无法预览独立启停模块及其覆盖。
- [ ] **实现。** 复用 fusion 的配置合并与宿主事务，模块状态通过现有持久化边界保存，拒绝无效候选。
- [ ] **验证 GREEN 和回归。** 同一命令通过；执行 Core 合并及 FlClashX app_flow 预览、更新、回滚用例。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(flclash): compose and update profile modules` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 14: Wi-Fi 场景

**Files:** FlClashX rewrite/crates/platform-windows/src/native/mod.rs、rewrite/crates/desktop-host/src/session.rs、rewrite/crates/contracts/src/config.rs、rewrite/ui/src/settings/NetworkOverridesPage.tsx。

**Interfaces:** 以平台 SSID 事件调用现有 DesktopHost 配置或选择动作，事件状态与手动覆盖由宿主处理。

- [ ] **写失败用例。** 新增 wifi_scene_switching，模拟进出、快速交替、未知 SSID、手动覆盖和错误回退。然后在 Windows x64 连接受控 Wi-Fi，观察实际 Core 策略及默认恢复。
- [ ] **执行 RED。** `cargo test --locked -p flclash-desktop-host wifi_scene_switching`。基线 SSID 变化无对应选择动作。
- [ ] **实现。** 复用宿主串行意图与平台网络接口接收 SSID，按事件代际抛弃过期切换。手动覆盖按当前场景保留。
- [ ] **验证 GREEN 和回归。** 同一命令通过；执行 Windows 原生场景验收、实际 Core app_flow 并记录 DHCP/SSID 变化后的配置与会话证据。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(flclash): switch profiles by Windows Wi-Fi scene` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 15: URL 重写

**Files:** crates/meow-config/src/raw.rs、crates/meow-listener/src/http_proxy.rs、crates/meow-listener/tests/http_proxy_strict.rs、integrations/flclash/src/engine.rs。

**Interfaces:** 显式 HTTP 和 mixed 明文入口接受声明式有序 HTTP 动作，用首条规则返回重定向。

- [ ] **写失败用例。** 新增 explicit_http_rewrite_redirect，断言 Location、状态、首个命中优先、未命中透传、CONNECT 仍建隧道。
- [ ] **执行 RED。** `cargo test -p meow-listener --locked --test http_proxy_strict explicit_http_rewrite_redirect`。基线命中用例被正常转发而没有重定向。
- [ ] **实现。** 在解析明文请求后接入有序匹配和校验的重定向响应，把配置透传给 FlClash Core 的 HTTP 与 mixed 入口。
- [ ] **验证 GREEN 和回归。** 同一命令通过；运行 http_proxy_strict 全套及 Core engine_flow 的显式 HTTP 路径。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(listener): redirect explicit HTTP requests` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 16: Map Local

**Files:** crates/meow-config/src/raw.rs、crates/meow-config/src/safe_path.rs、crates/meow-listener/src/http_proxy.rs、crates/meow-listener/tests/http_proxy_strict.rs。

**Interfaces:** 沿 URL 重写引入的有序规则表增加本地文件和固定响应动作。

- [ ] **写失败用例。** 新增 http_map_local_first_match，验证字节、状态、缺文件、越界拒绝、未命中代理，以及重写与本地响应同时匹配时以表中首项为准。
- [ ] **执行 RED。** `cargo test -p meow-listener --locked --test http_proxy_strict http_map_local_first_match`。基线不识别本地响应动作。
- [ ] **实现。** 在同一匹配结果处理动作，使用现有安全路径能力校验文件，保留直接匹配的性能边界。
- [ ] **验证 GREEN 和回归。** 同一命令通过；运行 http_proxy_strict 全套及实际 Core 的局部响应路径。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `feat(listener): map HTTP requests to local responses` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 17: Windows TUN

**Files:** crates/meow-listener/src/tun/windows_device.rs、windows_dns.rs、integrations/flclash/src/tun_routes.rs；必要时调整 FlClashX rewrite/crates/platform-windows 与原生宿主测试。

**Interfaces:** 复用 FlClash Core Windows TUN 启动、路由白名单与恢复入口。

- [ ] **写失败用例。** 在现有 tun_routes 添加 windows_tun_routes_and_restore，锁定已知路由和 LAN 差异。Windows x64 目标上实测流量、排除和关闭或启动失败后的 DNS 与路由恢复。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test tun_routes windows_tun_routes_and_restore`。基线出现具体配置或恢复差异；已等价行为记录相应通过证据。
- [ ] **实现。** 针对固定 Go 和 FlClash 配置差异调整设备或路由绑定，失败时清理本次拥有的系统改动。
- [ ] **验证 GREEN 和回归。** 同一命令和现有 tun_routes 通过；在目标 Windows 按 docs/tun.md 的原生入口验收，分别记录 ARM64 构建或运行证据。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `fix(tun): align Windows routes and restoration` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 18: macOS TUN

**Files:** crates/meow-listener/src/tun/device.rs、route.rs、outbound_binding.rs、integrations/flclash/src/tun_routes.rs。

**Interfaces:** 通过现有 macOS utun 路径接管流量，保留接口及路由归属。

- [ ] **写失败用例。** 新增 macos_tun_route_ownership 保护现有配置和停止清理行为。原生 macOS 验证路由、排除、流量和恢复，Intel 与 Apple silicon 分开记录。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test tun_routes macos_tun_route_ownership`。基线复现经确认的 macOS 差异。
- [ ] **实现。** 只更新 macOS 实际接口绑定、路由启动和恢复边界，并精确记录剩余差异。
- [ ] **验证 GREEN 和回归。** 同一命令、tun_routes 回归和 macOS 原生 docs/tun.md 对应验证通过。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `fix(tun): align macOS tunnel route ownership` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 19: Linux TUN

**Files:** crates/meow-listener/src/tun/system.rs、policy_route.rs、route.rs、integrations/flclash/src/tun_routes.rs。

**Interfaces:** 现有 Linux TUN 配置支持系统栈及 lwIP，记录与 Go 特殊栈的映射。

- [ ] **写失败用例。** 新增 linux_tun_route_compatibility，使用具备 TUN 权限的隔离环境验证规则分流、DNS、包含和排除、失败恢复，并分别验证两种仍支持的栈。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test tun_routes linux_tun_route_compatibility`。基线复现可修复的 Go 配置差异或路径失败。
- [ ] **实现。** 修正阶段化路由和 socket 绑定。对仍异于 Go 的栈给出可复现的记录。
- [ ] **验证 GREEN 和回归。** 同一命令、tun_routes 全套和 Linux 原生流量用例通过。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `fix(tun): align Linux tunnel routes` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 20: Android TUN

**Files:** integrations/flclash/src/mobile.rs、mobile_tun.rs、integrations/flclash/tests/mobile_contract.rs；只有宿主交互需要时改 Android 现有 VPN 契约。

**Interfaces:** 通过现有 JNI 配置、socket protect、VPN fd 和停止命令验证 Core。

- [ ] **写失败用例。** 新增 android_tun_fd_and_protection；目标设备覆盖授权、出站保护、传输、fd 转移、重启或停止。用测试专用握手材料。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test mobile_contract android_tun_fd_and_protection`。基线契约或目标设备缺失某项预期性质。
- [ ] **实现。** 让设备生命周期和 Core 代际共享正确的 fd 所有权和出站排除。
- [ ] **验证 GREEN 和回归。** 同一命令及移动端契约绿色，按目标 Android ABI 另附设备上的授权、转发与停止证据。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `fix(flclash): align Android TUN lifecycle` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。

### Task 21: HarmonyOS TUN

**Files:** integrations/flclash/src/ohos.rs、mobile_tun.rs、integrations/flclash/tests/mobile_contract.rs；必要时改 FlClashX 现有 HarmonyOS VPN 扩展。

**Interfaces:** 通过现有 C ABI 验证 VPN 授权、fd 与出站豁免。

- [ ] **写失败用例。** 新增 harmony_tun_restores_and_protects；目标环境覆盖转发、排除、fd 生命周期、重启和停止恢复。
- [ ] **执行 RED。** `cargo test --manifest-path $bridge --locked --test mobile_contract harmony_tun_restores_and_protects`。基线契约或真实目标已确认的行为不符。
- [ ] **实现。** 按现有 C ABI 和 socket 生命周期适配已确认的差异，保存每个目标的可检查证据。
- [ ] **验证 GREEN 和回归。** 同一命令及移动端契约绿色，记录 HarmonyOS 目标构建、设备授权和数据路径证据。
- [ ] **评审后独立提交。** 仅暂存本项文件，检查 `git diff --cached --check`，提交 `fix(flclash): align HarmonyOS TUN lifecycle` 并记录 `git rev-parse HEAD`。跨仓项对各仓分别执行。
