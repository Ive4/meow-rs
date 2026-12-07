# f4 新出站适配器 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task in the current session. Steps use checkbox syntax for tracking.

**Goal** 为选定的七种独立出站提供实际可用的本地服务路径，逐个核对 Mihomo 配置和数据行为。

**Architecture** 用薄的 ProxyAdapter 接到现有配置、路由、TCP/UDP 统计和失败路径。ShadowQUIC、Gost Relay、Sudoku、OpenVPN 使用 Rust 协议实现。组网适配器使用各自的用户态后端，所有新类型有独立 opt-in Cargo feature。

**Tech Stack** Tokio、现有 QUIC/TLS/smux、meow-wgstack、OpenVPN 官方对端、tsnet、libzt、EasyTier。

**Spec** [meow-rs 0.30.0-f4 代理服务基座设计](../specs/2026-12-07-meow-f4-proxy-service-design.md)

## Global Constraints

- 工作分支 `0.30.0-f4` 起自 `898daaf6126e31b19cfba7e63245291870e5c2b3`。保持官方 `0.30.0`，发行任务将维护号由 `3` 改为 `4`。
- 对照 Mihomo `v1.19.34` 的 `0455d0d28c4526937380505153e65a843d8612e8`。用临时目录及环回对端执行诊断与互通用例，密钥与公开节点凭据留在工作树之外。
- Windows x64 GNU 与 Linux x64 GNU 均用 Rust 1.100.1。系统代理、TUN、路由和 DNS 改动在隔离来宾执行。原生、模拟、交叉构建各自留证。
- 改动范围为 meow-rs。保留默认 `/ui` 和 `external-ui`。Clash of Rust 的 GUI、TUI 和 CLI 使用现有入口与本地制品验收，保留其已有编辑。
- 一次一项。目标测试、受影响回归、评审和独立本地提交均通过后，登记完整 SHA 并开始下一项。门槛失败就在本项排查。macOS 在其余功能之后按已批准的延期安排验收。
- [总计划](2026-12-07-meow-f4-implementation.md)规定跨文档顺序、系统环境、证据格式与提交检查。

## Review Focus

- O01–O03 各协议的认证失败保持在代理路径中，明文业务仅抵达受控目的地。
- O04 TCP/UDP carrier、证书错误及远端推送路由均与宿主网络隔离。
- O05 两个配置并行加入独立 tailnet，helper 不泄露认证材料并随内核运行结束。
- O06 本地 controller 拒绝、丢失合法成员状态及 ABI 缺失给出明确失败。
- O07 重载失败保持旧组网身份，销毁实例后退出节点和监听均释放。

---

## 文件职责

- `crates/meow-config/src/proxy_parser.rs` 按代理 type 和 Cargo feature 选择建造器并呈现字段错误。
- `crates/meow-common/src/adapter_type.rs` 登记各 type 的控制器名称。
- `crates/meow-proxy/src/{shadowquic,gost_relay,sudoku,openvpn,tailscale,zerotier,easytier}.rs` 各协议的 adapter 与最小后端入口。
- `crates/meow-proxy/src/overlay_helper.rs` O05 引入并供 O06 复用的私有进程传输。
- `integrations/{tailscale-helper,zerotier-helper}/` 受信部署用后端和本地构建记录。
- `crates/meow-app/tests/f4_new_outbounds.rs` 真实代理和独立对端的编排。开关关闭仍可验证缺口及明确错误。
- `docs/mihomo-api-compatibility.md` 按产品和平台登记支持模式、已验证对端与剩余差异。

## 实施任务

### O01 ShadowQUIC 出站

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-proxy/src/lib.rs` · Modify `crates/meow-proxy/Cargo.toml` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Create `crates/meow-proxy/src/shadowquic.rs` · Create/Test `crates/meow-app/tests/f4_new_outbounds.rs`

**Interfaces** 定义 ShadowQuicConfig、ShadowQuicAdapter::new(config: ShadowQuicConfig) -> Result<Self>，实现 ProxyAdapter。接收 v1.19.34 的 username、password、sni、alpn、quic-versions、udp-over-stream、zero-rtt、udp；对照 transport 层参数。

- [ ] 增加 `shadowquic_protocol_forwards_tcp_and_udp_with_go_peer`，按正常入口组织夹具。断言 `assert!(config_check_ok && tcp_echo_ok && udp_datagram_ok && udp_over_stream_ok)`、`assert!(!bad_password_connected && !unknown_quic_version_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds shadowquic_protocol_forwards_tcp_and_udp_with_go_peer -- --ignored --exact`。基线预期当前未知 type shadowquic 或无法转发。
- [ ] 先用 Go 自带 shadowquic listener 固定认证、TLS/ALPN、TCP 和两种 UDP 的样本。复用已有 QUIC、JLS 基础和现有 connect/dialer hooks。保留可供 I08 复用的认证及帧类型，检查失败时无选路回退。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds --features shadowquic shadowquic_protocol_forwards_tcp_and_udp_with_go_peer -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib` 与 `cargo test --locked -p meow-app --test offline_config_test`，预期已有类型、provider 和能力校验通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support shadowquic outbound"`，登记测试结果、提交 SHA 和下一项。

### O02 Gost Relay 出站

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-proxy/src/lib.rs` · Modify `crates/meow-proxy/Cargo.toml` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Create `crates/meow-proxy/src/gost_relay.rs` · Test `crates/meow-app/tests/f4_new_outbounds.rs`

**Interfaces** 定义 GostRelayConfig、GostRelayAdapter::new(config: GostRelayConfig) -> Result<Self>。消费 GostRelayOption 的 server、port、forward、udp、tls、mux、sni、username/password，保留证书校验。

- [ ] 增加 `gost_relay_authenticates_and_forwards_with_local_gost`，按正常入口组织夹具。断言 `assert!(config_check_ok && tcp_echo_ok && udp_echo_ok && tls_mux_ok)`、`assert!(!wrong_password_ok && !invalid_forward_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds gost_relay_authenticates_and_forwards_with_local_gost -- --ignored --exact`。基线预期当前未知 type gost-relay 或转发入口缺失。
- [ ] 按 Go Gost Relay wire 合同增加请求、响应状态与 UDP 帧。重用 TLS 与已存在的 mux 层，用官方 Gost 环回 relay 验证直目标、forward、TLS/mux 及错误认证各路。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds --features gost-relay gost_relay_authenticates_and_forwards_with_local_gost -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib` 与 `cargo test --locked -p meow-app --test offline_config_test`，预期已有类型、provider 和能力校验通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support gost relay outbound"`，登记测试结果、提交 SHA 和下一项。

### O03 Sudoku 出站

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-proxy/src/lib.rs` · Modify `crates/meow-proxy/Cargo.toml` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Create `crates/meow-proxy/src/sudoku.rs` · Test `crates/meow-app/tests/f4_new_outbounds.rs`

**Interfaces** 定义 SudokuConfig、SudokuAdapter::new(config: SudokuConfig) -> Result<Self>。接收 key、aead-method、padding-min: 10、padding-max: 100、table-type 与 Go 联动的可选封装。

- [ ] 增加 `sudoku_interops_with_go_cipher_and_padding_options`，按正常入口组织夹具。断言 `assert!(config_check_ok && authenticated_echo_ok && configured_padding_observed)`、`assert!(!wrong_key_ok && !inverted_padding_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds sudoku_interops_with_go_cipher_and_padding_options -- --ignored --exact`。基线预期当前未知 type sudoku 或连接无可解码数据。
- [ ] 运行 Go `listener/inbound/sudoku_test.go` 的对端样本后独立实现并测试正确密钥、实际业务传输、不同 table、无效范围与 UDP 能力。对 Go 限定为流的模式拒绝 UDP。保留服务端可复用帧，供 I10 使用。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds --features sudoku sudoku_interops_with_go_cipher_and_padding_options -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib` 与 `cargo test --locked -p meow-app --test offline_config_test`，预期已有类型、provider 和能力校验通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support sudoku outbound"`，登记测试结果、提交 SHA 和下一项。

### O04 OpenVPN 出站

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-proxy/src/lib.rs` · Modify `crates/meow-proxy/Cargo.toml` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Create `crates/meow-proxy/src/openvpn.rs` · Test `crates/meow-app/tests/f4_new_outbounds.rs`

**Interfaces** 定义 OpenVpnConfig、OpenVpnAdapter::new(config: OpenVpnConfig) -> Result<Self>。先固定 proto udp/tcp、dev tun、ca/cert/key、TLS verify、data-ciphers 的 AEAD 协商、tls-auth/tls-crypt、username/password、mtu/ping。沿用 meow_wgstack::outbound::OutboundStack 的用户态 TCP/UDP。

- [ ] 增加 `openvpn_relays_tcp_udp_in_isolated_user_space_tunnel`，按正常入口组织夹具。断言 `assert!(config_check_ok && udp_carrier_round_trip && tcp_carrier_round_trip)`、`assert!(inner_tcp_ok && inner_udp_ok && !wrong_ca_ok)`、`assert_eq!(host_network_after, host_network_before)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds openvpn_relays_tcp_udp_in_isolated_user_space_tunnel -- --ignored --exact`。基线预期当前未知 type openvpn，或握手后流未进入用户态网卡。
- [ ] 使用 OpenVPN 2.6 服务器及测试 CA，在隔离来宾验证 TLS 控制、可靠确认、数据密钥换代与数据报，限制只接受经测试的 OpenVPN 传输。如果服务推送默认路由，只应用到用户态实例。对额外未实现条件（如 TAP、旧压缩模式）按字段拒绝并登记差异。参照 [官方 OpenVPN 2.6 手册](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/)。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds --features openvpn openvpn_relays_tcp_udp_in_isolated_user_space_tunnel -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib` 与 `cargo test --locked -p meow-app --test offline_config_test`，预期已有类型、provider 和能力校验通过。 加 `cargo test --locked -p meow-wgstack --lib`。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support isolated openvpn outbound"`，登记测试结果、提交 SHA 和下一项。

### O05 Tailscale 出站

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-proxy/src/lib.rs` · Modify `crates/meow-proxy/Cargo.toml` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Create `crates/meow-proxy/src/tailscale.rs` · Create `crates/meow-proxy/src/overlay_helper.rs` · Create `integrations/tailscale-helper/go.mod` · Create `integrations/tailscale-helper/go.sum` · Create `integrations/tailscale-helper/main.go` · Test `crates/meow-app/tests/f4_new_outbounds.rs`

**Interfaces** 定义 TailscaleConfig、TailscaleAdapter::new(config: TailscaleConfig) -> Result<Self>。消费 hostname/auth-key/control-url/state-dir/ephemeral/accept-routes/exit-node/exit-node-allow-lan-access/udp。

- [ ] 增加 `tailscale_routes_through_owned_tailnet_without_system_network_changes`，按正常入口组织夹具。断言 `assert!(config_check_ok && tailnet_tcp_ok && tailnet_udp_ok && approved_exit_node_ok)`、`assert!(!bad_key_joined && !helper_alive_after_shutdown)`、`assert_eq!(different_state_dirs_used, 2)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds tailscale_routes_through_owned_tailnet_without_system_network_changes -- --ignored --exact`。基线预期当前未知 type tailscale、无法加入受控组网或 UDP 未转发。
- [ ] 用 [tsnet.Server](https://pkg.go.dev/tailscale.com/tsnet#Server) 构建受信 helper，启动路径只来自受信启动环境 MEOW_TAILSCALE_HELPER，托管配置无法指定任意可执行文件。复用私有 stdin/stdout 帧协议 v1，长度 u32 大端、请求 ID u64，版本握手、open(TCP|UDP,target)、data(UDP 附目标/源)、close、error。限制帧 1 MiB，关闭所有流和子进程。用本地 Headscale 与不同状态目录实测双实例、认证、UDP、退出节点与已有普通代理。记录 pinned Go 模块和两个 GNU 平台制品检查。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds --features tailscale tailscale_routes_through_owned_tailnet_without_system_network_changes -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib` 与 `cargo test --locked -p meow-app --test offline_config_test`，预期已有类型、provider 和能力校验通过。、`go test ./...` 在 `integrations/tailscale-helper` 运行并在两发布平台复测状态目录隔离。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support tailscale outbound with a userspace backend"`，登记测试结果、提交 SHA 和下一项。

### O06 ZeroTier 出站

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-proxy/src/lib.rs` · Modify `crates/meow-proxy/Cargo.toml` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Modify `crates/meow-proxy/src/overlay_helper.rs` · Create `crates/meow-proxy/src/zerotier.rs` · Create `integrations/zerotier-helper/CMakeLists.txt` · Create `integrations/zerotier-helper/main.cpp` · Test `crates/meow-app/tests/f4_new_outbounds.rs`

**Interfaces** 定义 ZeroTierConfig、ZeroTierAdapter::new(config: ZeroTierConfig) -> Result<Self>。消费 network、identity-secret、state-dir、planet、udp、dns/remote-dns-resolve 和套接字能力。重用 O05 私有 IPC v1。

- [ ] 增加 `zerotier_forwards_to_authorized_overlay_peer_and_cleans_state`，按正常入口组织夹具。断言 `assert!(config_check_ok && authorized_network_tcp_ok && authorized_network_udp_ok)`、`assert!(!wrong_network_joined && missing_backend_is_explicit)`、`assert_eq!(host_network_after, host_network_before)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds zerotier_forwards_to_authorized_overlay_peer_and_cleans_state -- --ignored --exact`。基线预期当前未知 type zerotier 或无法加入授权网络。
- [ ] 使用 [ZeroTier Sockets](https://github.com/zerotier/libzt) 的用户态 socket 库，每节点一个受限 helper，路径由 MEOW_ZEROTIER_HELPER 指定。依赖的许可证、锁定版本及 Windows/Linux GNU ABI 先实证。隔离 planet/controller 和真实成员节点，验证入网授权、独立身份、数据收发和重启状态。文档登记未由后端提供的可选能力。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds --features zerotier zerotier_forwards_to_authorized_overlay_peer_and_cleans_state -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib` 与 `cargo test --locked -p meow-app --test offline_config_test`，预期已有类型、provider 和能力校验通过。 与 `cmake --build <libzt-helper-build>`，两平台执行 O05 IPC 回归及 O06 实网测试。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support zerotier outbound with userspace sockets"`，登记测试结果、提交 SHA 和下一项。

### O07 EasyTier 出站

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-proxy/src/lib.rs` · Modify `crates/meow-proxy/Cargo.toml` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `crates/meow-app/Cargo.toml` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Create `crates/meow-proxy/src/easytier.rs` · Test `crates/meow-app/tests/f4_new_outbounds.rs`

**Interfaces** 定义 EasyTierConfig、EasyTierAdapter::new(config: EasyTierConfig) -> Result<Self>。消费 network-name、network-secret、hostname、ipv4/dhcp、peers/listeners、exit-nodes、state-dir、udp 与 accept-dns。

- [ ] 增加 `easytier_two_owned_peers_forward_without_installing_host_routes`，按正常入口组织夹具。断言 `assert!(config_check_ok && overlay_tcp_ok && overlay_udp_ok && configured_exit_route_ok)`、`assert!(!wrong_network_secret_joined && reload_keeps_previous_peer)`、`assert_eq!(host_routes_after, host_routes_before)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds easytier_two_owned_peers_forward_without_installing_host_routes -- --ignored --exact`。基线预期当前未知 type easytier 或对端网段未转发。
- [ ] 锁定 Go 对照版本引用的 [EasyTier](https://github.com/EasyTier/EasyTier) Rust 核心源版本。使用其用户态节点与虚拟网卡接口，把包交给现有用户态 OutboundStack。实测声明的去中心组网、peer 重连、合法 exit-nodes 和失败后保留原实例。完成锁文件、许可证、双 GNU 构建与端到端传输。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_new_outbounds --features easytier easytier_two_owned_peers_forward_without_installing_host_routes -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib` 与 `cargo test --locked -p meow-app --test offline_config_test`，预期已有类型、provider 和能力校验通过。 与 `cargo test --locked -p meow-wgstack --lib`，预期未启用时不拉入 EasyTier 后端。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support easytier outbound with an isolated stack"`，登记测试结果、提交 SHA 和下一项。
