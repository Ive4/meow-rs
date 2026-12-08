# f4 新入站与现有入站扩展 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task in the current session. Steps use checkbox syntax for tracking.

**Goal** 让命名入站、顶层转发和已有协议的配置进入真实监听、认证和路由路径。

**Architecture** RawListener 与 ListenerSpec 承接配置。meow-app 复用现有生命周期绑定和停止监听。各协议用对端验证业务 TCP/UDP、认证、统计与错误。

**Tech Stack** Tokio、meow-listener、meow-tunnel、Mihomo Go 客户端、现有 TLS/QUIC/smux。

**Spec** [meow-rs 0.30.0-f4 代理服务基座设计](../specs/2026-12-07-meow-f4-proxy-service-design.md)

## Global Constraints

- 工作分支 `0.30.0-f4` 起自 `898daaf6126e31b19cfba7e63245291870e5c2b3`。保持官方 `0.30.0`，发行任务将维护号由 `3` 改为 `4`。
- 对照 Mihomo `v1.19.34` 的 `0455d0d28c4526937380505153e65a843d8612e8`。用临时目录及环回对端执行诊断与互通用例，密钥与公开节点凭据留在工作树之外。
- Windows x64 GNU 与 Linux x64 GNU 均用 Rust 1.100.1。系统代理、TUN、路由和 DNS 改动在隔离来宾执行。原生、模拟、交叉构建各自留证。
- 改动范围为 meow-rs。保留默认 `/ui` 和 `external-ui`。Clash of Rust 的 GUI、TUI 和 CLI 使用现有入口与本地制品验收，保留其已有编辑。
- 一次一项。目标测试、受影响回归、评审和独立本地提交均通过后，登记完整 SHA 并开始下一项。门槛失败就在本项排查。macOS 在其余功能之后按已批准的延期安排验收。
- [总计划](2026-12-07-meow-f4-implementation.md)规定跨文档顺序、系统环境、证据格式与提交检查。

## Review Focus

- I01/I02 命名和顶层 tunnel 共享规则、统计与关闭行为，目标解析失败保留旧监听。
- I03–I06 协议身份和用户路由在实际业务收发中可观察，错误密码不进入路由。
- I07–I12 Realm 过期、UDP 模式和失败的 TLS 认证不留下会话。
- I13–I20 外层加密、证书或复用失败有明确边界，已有模式可继续使用。
- I21–I28 VLESS 的原 Vision/XUDP 和每个新增入口分别通过互通与关闭回归。

---

## 文件职责

- `crates/meow-config/src/raw.rs` RawListener 协议字段与顶层 tunnels 两种形态。
- `crates/meow-config/src/lib.rs` ListenerSpec 与多地址监听校验。
- `crates/meow-app/src/main.rs` 能力门控和既有启动、重载与关闭。
- `crates/meow-listener/src/{tunnel,snell,vmess,trojan,hysteria2,hysteria2_realm,tuic,shadowquic,mieru,sudoku,trusttunnel}.rs` 服务端协议协商和数据处理。
- `crates/meow-listener/src/{shadowsocks,anytls,vless}.rs` 已有类型的外层传输与身份。
- `crates/meow-app/tests/f4_inbounds.rs` 编排独立客户端、真实 meow listener 与 echo，使用临时证书和配置。

## 实施任务

### I01 命名 tunnel 入站

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/lib.rs` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Create `crates/meow-listener/src/tunnel.rs` · Create/Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 listeners[].type: tunnel、listen/port、network: [tcp, udp]、target、proxy。提供命名 ListenerSpec 与现有 run_on 生存期入口，认证后上报连接及用户。

- [ ] 增加 `named_tunnel_forwards_tcp_udp_and_preserves_source_metadata`，按正常入口组织夹具。断言 `assert!(tcp_ok && udp_ok && routed_connection_named_tunnel && !missing_target_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds named_tunnel_forwards_tcp_udp_and_preserves_source_metadata -- --ignored --exact`。基线预期报告未知或未启用的监听类型，或实际客户端认证/数据流未达 echo。
- [ ] 在现有 TCP/UDP 入口将固定 target 交给 Tunnel，保留 IN-NAME/IN-TYPE、固定 proxy 与规则选路语义。实测绑定失败与关闭后重绑。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-tunnel named_tunnel_forwards_tcp_udp_and_preserves_source_metadata -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，并回归前序对应出站与传输。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: add tunnel inbound"`，登记测试结果、提交 SHA 和下一项。

### I02 顶层 tunnels 声明

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/tunnel.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 I01 建造器。接收 `tcp/udp,127.0.0.1:<port>,127.0.0.1:<target>,DIRECT` 与 `network/address/target/proxy` 映射。

- [ ] 增加 `top_level_tunnels_accepts_scalar_and_mapping_with_same_route`，按正常入口组织夹具。断言 `assert!(scalar_tcp_ok && mapping_udp_ok)`、`assert_eq!(bad_update_status, 400)`、`assert_eq!(old_target_after_bad_update, previous_target)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-tunnel top_level_tunnels_accepts_scalar_and_mapping_with_same_route -- --ignored --exact`。基线预期顶层 tunnels 被忽略或无法热应用。
- [ ] 两种形态归一至同一 listener，按 Go 保留无 proxy 与显式 proxy 的区别。应用前验证未知协议、地址/代理缺失与重复端口。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib` 和 I01。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: apply top level mihomo tunnel declarations"`，登记测试结果、提交 SHA 和下一项。

### I03 Snell 入站

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/lib.rs` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Modify `crates/meow-proxy/src/snell/mod.rs` · Create `crates/meow-listener/src/snell.rs` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 listeners[].type: snell、psk、version、udp、obfs-opts；P15/P16 的 v1/v2。提供命名 ListenerSpec 与现有 run_on 生存期入口，认证后上报连接及用户。

- [ ] 增加 `snell_inbound_interops_at_supported_versions`，按正常入口组织夹具。断言 `assert!(all_go_server_versions_echo && configured_udp_echo && !invalid_psk_connected)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds snell_inbound_interops_at_supported_versions -- --ignored --exact`。基线预期报告未知或未启用的监听类型，或实际客户端认证/数据流未达 echo。
- [ ] 对照 Go listener/inbound/snell 的服务器支持版本、可选 obfs 和有状态 TCP/UDP；用 Go outbound 与固定 Snell 向量验证，v1/v2 不虚报 UDP。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-snell snell_inbound_interops_at_supported_versions -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，并回归前序对应出站与传输。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: add snell inbound"`，登记测试结果、提交 SHA 和下一项。

### I04 VMess 入站

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/lib.rs` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Modify `crates/meow-proxy/src/vmess/mod.rs` · Create `crates/meow-listener/src/vmess.rs` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 listeners[].type: vmess、users[{username,uuid,alterId}]、listen/port、证书与传输选项。提供命名 ListenerSpec 与现有 run_on 生存期入口，认证后上报连接及用户。

- [ ] 增加 `vmess_inbound_authenticates_go_clients_and_applies_user_rule`，按正常入口组织夹具。断言 `assert!(auth_tcp_ok && supported_udp_ok && in_user_rule_hit && !bad_uuid_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds vmess_inbound_authenticates_go_clients_and_applies_user_rule -- --ignored --exact`。基线预期报告未知或未启用的监听类型，或实际客户端认证/数据流未达 echo。
- [ ] 共享 VMess 认证头与加密帧，验证 Go 原生、TLS、WS/gRPC 的客户端。实现时使用 P07–P09 和当前 server 传输工具，列出 Go 其它封装如 mKCP/Mekya 的实测或限制。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-vmess vmess_inbound_authenticates_go_clients_and_applies_user_rule -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，并回归前序对应出站与传输。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: add vmess inbound"`，登记测试结果、提交 SHA 和下一项。

### I05 Trojan 入站

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/lib.rs` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Modify `crates/meow-proxy/src/trojan.rs` · Create `crates/meow-listener/src/trojan.rs` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 listeners[].type: trojan、users[{username,password}]、certificate/private-key、gRPC 与 WS。提供命名 ListenerSpec 与现有 run_on 生存期入口，认证后上报连接及用户。

- [ ] 增加 `trojan_inbound_routes_tcp_and_udp_from_go_clients`，按正常入口组织夹具。断言 `assert!(tcp_udp_ok && grpc_ok && authenticated_user_route && !wrong_password_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds trojan_inbound_routes_tcp_and_udp_from_go_clients -- --ignored --exact`。基线预期报告未知或未启用的监听类型，或实际客户端认证/数据流未达 echo。
- [ ] 共享 Trojan 认证帧，先确认 TLS 与身份后交 Tunnel。验证 Go 客户端的 TLS、gRPC/WS 及配置的 fallback。错误密码不得进入业务流。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-trojan trojan_inbound_routes_tcp_and_udp_from_go_clients -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，并回归前序对应出站与传输。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: add trojan inbound"`，登记测试结果、提交 SHA 和下一项。

### I06 Hysteria2 入站

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/lib.rs` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Modify `crates/meow-proxy/src/hysteria2/mod.rs` · Create `crates/meow-listener/src/hysteria2.rs` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 listeners[].type: hysteria2、users、certificate/private-key、obfs、up/down。提供命名 ListenerSpec 与现有 run_on 生存期入口，认证后上报连接及用户。

- [ ] 增加 `hysteria2_inbound_validates_users_and_routes_datagrams`，按正常入口组织夹具。断言 `assert!(go_tcp_ok && go_udp_ok && obfs_peer_ok && !bad_token_opened)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds hysteria2_inbound_validates_users_and_routes_datagrams -- --ignored --exact`。基线预期报告未知或未启用的监听类型，或实际客户端认证/数据流未达 echo。
- [ ] 基于现有 QUIC 和 Hysteria2 TCP/UDP 会话格式实现 server。用 Go outbound 验证 TCP、datagram、认证与限额，覆盖关闭时释放。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-hysteria2 hysteria2_inbound_validates_users_and_routes_datagrams -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，并回归前序对应出站与传输。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: add hysteria2 inbound"`，登记测试结果、提交 SHA 和下一项。

### I07 Hysteria2 Realm 服务与入站注册

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/lib.rs` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Modify `crates/meow-listener/src/hysteria2.rs` · Create `crates/meow-listener/src/hysteria2_realm.rs` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 listeners[].type: hysteria2-realm、token、max-realms、max-realms-per-ip、realm-name-pattern、TLS；Hysteria2 服务注册选项。提供命名 ListenerSpec 与现有 run_on 生存期入口，认证后上报连接及用户。

- [ ] 增加 `hysteria2_realm_inbound_rendezvous_with_local_go_participants`，按正常入口组织夹具。断言 `assert!(rendezvous_addresses_valid && realm_tcp_udp_ok && rejected_bad_token && quota_enforced)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds hysteria2_realm_inbound_rendezvous_with_local_go_participants -- --ignored --exact`。基线预期报告未知或未启用的监听类型，或实际客户端认证/数据流未达 echo。
- [ ] 复用 P12 协商和 I06 业务传输，按 Go 区分 rendezvous 控制服务与数据监听。用两个受控对端和 STUN 测试过期令牌、成功拨号和重载。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-hysteria2-realm hysteria2_realm_inbound_rendezvous_with_local_go_participants -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，并回归前序对应出站与传输。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: add hysteria2-realm inbound"`，登记测试结果、提交 SHA 和下一项。

### I08 TUIC 入站

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/lib.rs` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Modify `crates/meow-proxy/src/tuic.rs` · Create `crates/meow-listener/src/tuic.rs` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 listeners[].type: tuic、users、token、certificate/private-key、udp config；P13 UoT。提供命名 ListenerSpec 与现有 run_on 生存期入口，认证后上报连接及用户。

- [ ] 增加 `tuic_inbound_accepts_go_auth_tcp_udp_and_uot`，按正常入口组织夹具。断言 `assert!(declared_versions_ok && datagram_ok && uot_ok && !wrong_user_connected)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds tuic_inbound_accepts_go_auth_tcp_udp_and_uot -- --ignored --exact`。基线预期报告未知或未启用的监听类型，或实际客户端认证/数据流未达 echo。
- [ ] 复用既有 QUIC 和 TUIC 版本层，测试各受支持版本 token 或 UUID 登录、Go TCP、native/stream UDP 和关闭清理。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-tuic tuic_inbound_accepts_go_auth_tcp_udp_and_uot -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，并回归前序对应出站与传输。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: add tuic inbound"`，登记测试结果、提交 SHA 和下一项。

### I09 ShadowQUIC 入站

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/lib.rs` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Modify `crates/meow-proxy/src/shadowquic.rs` · Create `crates/meow-listener/src/shadowquic.rs` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 listeners[].type: shadowquic、users、QUIC 和 `jls-config` 等 v1.19.34 选项；O01 wire 层。提供命名 ListenerSpec 与现有 run_on 生存期入口，认证后上报连接及用户。

- [ ] 增加 `shadowquic_inbound_matches_go_jls_auth_and_both_udp_modes`，按正常入口组织夹具。断言 `assert!(go_tcp_ok && datagram_ok && udp_over_stream_ok && !unauthorized_proxy_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds shadowquic_inbound_matches_go_jls_auth_and_both_udp_modes -- --ignored --exact`。基线预期报告未知或未启用的监听类型，或实际客户端认证/数据流未达 echo。
- [ ] 用 O01 帧与认证建立 server。用 Go 客户端分别验 UDP 模式、未知 QUIC 版本和被拒绝的用户。认证前不创建业务记录。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-shadowquic shadowquic_inbound_matches_go_jls_auth_and_both_udp_modes -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，并回归前序对应出站与传输。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: add shadowquic inbound"`，登记测试结果、提交 SHA 和下一项。

### I10 Mieru 入站

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/lib.rs` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Modify `crates/meow-proxy/src/mieru.rs` · Create `crates/meow-listener/src/mieru.rs` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 listeners[].type: mieru、users、transport、traffic-pattern、user-hint-is-mandatory、tcp-idle-timeout；P14。提供命名 ListenerSpec 与现有 run_on 生存期入口，认证后上报连接及用户。

- [ ] 增加 `mieru_inbound_authenticates_go_tcp_udp_carriers`，按正常入口组织夹具。断言 `assert!(tcp_carrier_echo && udp_carrier_echo && in_user_rule_hit && !wrong_user_echo)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds mieru_inbound_authenticates_go_tcp_udp_carriers -- --ignored --exact`。基线预期报告未知或未启用的监听类型，或实际客户端认证/数据流未达 echo。
- [ ] 用已有 codec 接收会话并把已认证流量交给 Tunnel；Go 客户端分别验证 TCP/UDP carrier、参数错误和 session 回收。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-mieru mieru_inbound_authenticates_go_tcp_udp_carriers -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，并回归前序对应出站与传输。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: add mieru inbound"`，登记测试结果、提交 SHA 和下一项。

### I11 Sudoku 入站

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/lib.rs` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Modify `crates/meow-proxy/src/sudoku.rs` · Create `crates/meow-listener/src/sudoku.rs` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 listeners[].type: sudoku、key、aead-method、table-type、padding-min/max；O03。提供命名 ListenerSpec 与现有 run_on 生存期入口，认证后上报连接及用户。

- [ ] 增加 `sudoku_inbound_uses_go_cipher_table_and_rejects_invalid_peers`，按正常入口组织夹具。断言 `assert!(go_cipher_round_trip && measured_padding_within_range && !bad_key_echo)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds sudoku_inbound_uses_go_cipher_table_and_rejects_invalid_peers -- --ignored --exact`。基线预期报告未知或未启用的监听类型，或实际客户端认证/数据流未达 echo。
- [ ] 使用 O03 共用帧实现 server。用 Go 客户端验证内层数据和 UDP 能力，区分 TLS wrapper 与业务密码。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-sudoku sudoku_inbound_uses_go_cipher_table_and_rejects_invalid_peers -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，并回归前序对应出站与传输。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: add sudoku inbound"`，登记测试结果、提交 SHA 和下一项。

### I12 TrustTunnel 入站

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/Cargo.toml` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/lib.rs` · Modify `crates/meow-common/src/adapter_type.rs` · Modify `Cargo.lock` · Modify `docs/mihomo-api-compatibility.md` · Modify `crates/meow-proxy/src/lib.rs` · Create `crates/meow-listener/src/trusttunnel.rs` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费 listeners[].type: trusttunnel、users、certificate/private-key、network；H2/H3、TLS 身份与拥塞配置。提供命名 ListenerSpec 与现有 run_on 生存期入口，认证后上报连接及用户。

- [ ] 增加 `trusttunnel_inbound_transfers_on_go_h2_and_h3_clients`，按正常入口组织夹具。断言 `assert!(go_h2_tcp_udp_ok && go_h3_tcp_udp_ok && !bad_credentials_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds trusttunnel_inbound_transfers_on_go_h2_and_h3_clients -- --ignored --exact`。基线预期报告未知或未启用的监听类型，或实际客户端认证/数据流未达 echo。
- [ ] 复用 meow-proxy 已验证 framing 与 HTTP/2/HTTP/3 底层。通过 Go 或官方本地客户端证明认证、CONNECT、UDP、多会话取消和证书错误。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds --features listener-trusttunnel trusttunnel_inbound_transfers_on_go_h2_and_h3_clients -- --ignored --exact`。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，并回归前序对应出站与传输。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: add trusttunnel inbound"`，登记测试结果、提交 SHA 和下一项。

### I13 Shadowsocks 入站 ShadowTLS

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/shadowsocks.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/shadow_tls.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 shadowsocks ListenerSpec，增加 shadow-tls 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `ss_inbound_shadowtls_has_authenticated_nested_tcp`，按正常入口组织夹具。断言 `assert!(stock_client_tcp_ok && wrong_outer_key_never_routes)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds ss_inbound_shadowtls_has_authenticated_nested_tcp -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 按 Go ShadowTLS 选项连接 server wrapper，成功后交现有 SS 读取。覆盖多个 wrapper 的冲突，以及原 simple-obfs 和 SS UDP。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-shadowsocks --lib shadowsocks` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: ss inbound shadowtls has authenticated nested tcp"`，登记测试结果、提交 SHA 和下一项。

### I14 Shadowsocks 入站 ReSTLS

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/shadowsocks.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/restls/mod.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 shadowsocks ListenerSpec，增加 res-tls 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `ss_inbound_restls_uses_go_script_and_auth`，按正常入口组织夹具。断言 `assert!(go_restls_tcp_ok && !wrong_restls_password_routed)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds ss_inbound_restls_uses_go_script_and_auth -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 使用现有 ReSTLS TLS/script 和服务端断言，核对 Go 有效版本及错误 script。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-shadowsocks --lib shadowsocks` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: ss inbound restls uses go script and auth"`，登记测试结果、提交 SHA 和下一项。

### I15 Shadowsocks 入站 JLS

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/shadowsocks.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/jls/mod.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 shadowsocks ListenerSpec，增加 jls-config 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `ss_inbound_jls_rejects_unauthenticated_data`，按正常入口组织夹具。断言 `assert!(go_jls_tcp_ok && !bad_jls_credential_routed)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds ss_inbound_jls_rejects_unauthenticated_data -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 共用 JLS TLS 真正验证服务器身份和内层 SS 认证，保持 cover 与业务连接各自路径。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-shadowsocks --lib shadowsocks` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: ss inbound jls rejects unauthenticated data"`，登记测试结果、提交 SHA 和下一项。

### I16 Shadowsocks 入站 KCP

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/shadowsocks.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/kcptun/mod.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 shadowsocks ListenerSpec，增加 kcp-tun 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `ss_inbound_kcp_forwards_only_after_valid_kcp_session`，按正常入口组织夹具。断言 `assert!(go_kcp_inner_tcp_ok && !invalid_kcp_options_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds ss_inbound_kcp_forwards_only_after_valid_kcp_session -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 将 KCP session 接入现有 SS 流，用本地 KCP 对端确认实际 carrier、关闭和错误认证清理。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-shadowsocks --lib shadowsocks` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: ss inbound kcp forwards only after valid kcp session"`，登记测试结果、提交 SHA 和下一项。

### I17 Shadowsocks 入站 mux

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/shadowsocks.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-proxy/src/mux/smux.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 shadowsocks ListenerSpec，增加 mux-option 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `ss_inbound_mux_isolates_two_streams_and_udp`，按正常入口组织夹具。断言 `assert_eq!(demux_echoes, [b"A", b"B"]); assert!(close_drains_mux)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds ss_inbound_mux_isolates_two_streams_and_udp -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 复用现有 mux 实现，验证 Go 支持模式、并行流隔离及关闭后统计，保留裸流。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-shadowsocks --lib shadowsocks` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: ss inbound mux isolates two streams and udp"`，登记测试结果、提交 SHA 和下一项。

### I18 AnyTLS 入站 mTLS

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/anytls.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/tls/server.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 anytls ListenerSpec，增加 client-auth-type/client-auth-cert 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `anytls_inbound_mtls_requires_expected_client_root`，按正常入口组织夹具。断言 `assert!(client_with_fixture_ca_ok && !absent_or_untrusted_client_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds anytls_inbound_mtls_requires_expected_client_root -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 复用 C14 的 TlsClientAuthPolicy 与客户端证书校验，业务身份仍由 AnyTLS 用户匹配。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-anytls --lib anytls` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: anytls inbound mtls requires expected client root"`，登记测试结果、提交 SHA 和下一项。

### I19 AnyTLS 入站 ECH

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/anytls.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/tls/server.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 anytls ListenerSpec，增加 ech-key 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `anytls_inbound_accepts_go_ech_with_matched_key`，按正常入口组织夹具。断言 `assert!(ech_peered && inner_auth_echo_ok && !wrong_ech_key_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds anytls_inbound_accepts_go_ech_with_matched_key -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 复用已有 ECH 能力，加载本地 key 并验证 Go 客户端。证书和内层身份仍生效。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-anytls --lib anytls` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: anytls inbound accepts go ech with matched key"`，登记测试结果、提交 SHA 和下一项。

### I20 AnyTLS 入站外层传输

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/anytls.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/lib.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 anytls ListenerSpec，增加 shadow-tls/res-tls/jls-config 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `anytls_inbound_uses_existing_server_outer_transports`，按正常入口组织夹具。断言 `assert!(shadowtls_echo && restls_echo && jls_echo && !incompatible_stack_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds anytls_inbound_uses_existing_server_outer_transports -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 用 I13–I15 已验 server wrapper，分别验证三种协议与互斥配置。共享同一外层选择器，回归默认 TLS、padding-scheme 和 UoT。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-anytls --lib anytls` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: anytls inbound uses existing server outer transports"`，登记测试结果、提交 SHA 和下一项。

### I21 VLESS 普通流与显式明文 opt-in

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/vless.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-listener/src/vless_xudp.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 vless ListenerSpec，增加 users[].flow 空值、allow-insecure 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `vless_inbound_accepts_plain_flow_over_tls_and_explicit_local_plaintext`，按正常入口组织夹具。断言 `assert!(raw_vless_tls_echo && opt_in_plaintext_echo && !implicit_plaintext_allowed && existing_vision_echo)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds vless_inbound_accepts_plain_flow_over_tls_and_explicit_local_plaintext -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 为普通 flow 建立 TLS 路径。明文只在显式 allow-insecure: true 启用，保留安全默认值。覆盖坏 UUID、TLS、REALITY、Vision/XUDP。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-vless --test vless_listener_integration` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: vless inbound accepts plain flow over tls and explicit local plaintext"`，登记测试结果、提交 SHA 和下一项。

### I22 VLESS 入站 WebSocket

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/vless.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/lib.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 vless ListenerSpec，增加 ws-path 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `vless_inbound_websocket_checks_path_and_relays_go_client`，按正常入口组织夹具。断言 `assert!(ws_tcp_and_udp_ok && !wrong_ws_path_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds vless_inbound_websocket_checks_path_and_relays_go_client -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 用当前 WS server 接 I21 的 VLESS 协商，验证路径、认证、UDP 和错误客户端关闭。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-vless --test vless_listener_integration` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: vless inbound websocket checks path and relays go client"`，登记测试结果、提交 SHA 和下一项。

### I23 VLESS 入站 gRPC

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/vless.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/grpc.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 vless ListenerSpec，增加 grpc-service-name 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `vless_inbound_grpc_routes_only_configured_service`，按正常入口组织夹具。断言 `assert!(grpc_echo_ok && !different_service_ok && grpc_session_drained)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds vless_inbound_grpc_routes_only_configured_service -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 用 P09/P10 的 gRPC 层建 server stream，验证服务名、认证与取消传播。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-vless --test vless_listener_integration` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: vless inbound grpc routes only configured service"`，登记测试结果、提交 SHA 和下一项。

### I24 VLESS 入站 XHTTP

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/vless.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/xhttp.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 vless ListenerSpec，增加 xhttp-config 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `vless_inbound_xhttp_pairs_go_client_upload_and_download`，按正常入口组织夹具。断言 `assert!(xhttp_modes_echo && !unknown_session_allowed && open_streams_after_close == 0)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds vless_inbound_xhttp_pairs_go_client_upload_and_download -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 用 P04–P06 的 stream-one、stream-up、packet-up 和 H3 会话契约，由 Go 对端验证配对、关闭及证书失败。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-vless --test vless_listener_integration` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: vless inbound xhttp pairs go client upload and download"`，登记测试结果、提交 SHA 和下一项。

### I25 VLESS 入站 mTLS 与 ECH

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/vless.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/tls/server.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 vless ListenerSpec，增加 client-auth-type/client-auth-cert/ech-key 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `vless_inbound_mtls_and_ech_keep_vision_identity_check`，按正常入口组织夹具。断言 `assert!(valid_tls_client_echo && ech_handshake_observed && !invalid_cert_or_ech_key_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds vless_inbound_mtls_and_ech_keep_vision_identity_check -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 接入 C14、I18、I19 的 TLS server 字段，核对和 REALITY、明文模式的互斥。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-vless --test vless_listener_integration` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: vless inbound mtls and ech keep vision identity check"`，登记测试结果、提交 SHA 和下一项。

### I26 VLESS 入站外层传输

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/vless.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-transport/src/lib.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 vless ListenerSpec，增加 shadow-tls/res-tls/jls-config 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `vless_inbound_uses_shared_server_outer_transports`，按正常入口组织夹具。断言 `assert!(shadowtls_echo && restls_echo && jls_echo && !incompatible_stack_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds vless_inbound_uses_shared_server_outer_transports -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 复用 I13–I15 的 server wrapper 和 I20 选择器，分别测试传输，内层 UUID 认证保持生效。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-vless --test vless_listener_integration` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: vless inbound uses shared server outer transports"`，登记测试结果、提交 SHA 和下一项。

### I27 VLESS 入站 payload decryption

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/vless.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-proxy/src/vless_adapter.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 vless ListenerSpec，增加 decryption 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `vless_inbound_negotiates_configured_decryption_with_reference_client`，按正常入口组织夹具。断言 `assert!(active_encryption_echo && !wrong_key_ok && none_mode_echo)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds vless_inbound_negotiates_configured_decryption_with_reference_client -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 对照 Go 非 none 选项和当前 VLESS 加密客户端，用本地测试键验证业务解密、错误密钥与重放，回归 none。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-vless --test vless_listener_integration` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: vless inbound negotiates configured decryption with reference client"`，登记测试结果、提交 SHA 和下一项。

### I28 VLESS 入站 mux

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/vless.rs` · Modify `crates/meow-listener/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Modify `crates/meow-proxy/src/mux/smux.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_inbounds.rs`

**Interfaces** 消费现有 vless ListenerSpec，增加 mux-option 的 Go 输入形态。业务认证后沿用 Tunnel。

- [ ] 增加 `vless_inbound_mux_tracks_multiple_authenticated_flows`，按正常入口组织夹具。断言 `assert_eq!(concurrent_replies, [b"A", b"B"]); assert!(udp_echo && no_active_flows_after_close)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_inbounds vless_inbound_mux_tracks_multiple_authenticated_flows -- --ignored --exact`。基线预期当前选项拒绝、忽略或不能与 Go 客户端互通。
- [ ] 复用 I17 的接收复用接口，以 Go VLESS mux 实际转发。覆盖不支持的 Vision/传输组合、错误帧及关闭清理。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-listener --features listener-vless --test vless_listener_integration` 及 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-config --lib`，预期现有无扩展开关的监听保持兼容。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: vless inbound mux tracks multiple authenticated flows"`，登记测试结果、提交 SHA 和下一项。
