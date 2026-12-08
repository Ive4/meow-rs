# f4 现有出站传输补齐 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task in the current session. Steps use checkbox syntax for tracking.

**Goal** 以现有出站为基础增加漏掉的传输和模式，并以具备独立协议实现的本地对端验证数据。

**Architecture** 用现有 ProxyAdapter 契约、组和拨号生命周期。增量加入协议级模式，经原 CLI 配置进入代理链。每个任务与基线测试对照有效流量、坏配置和坏验证。

**Tech Stack** meow-proxy、meow-transport、TLS/HTTP/QUIC、meow-wireguard、Mihomo v1.19.34 或协议的可运行官方对端。

**Spec** [meow-rs 0.30.0-f4 代理服务基座设计](../specs/2026-12-07-meow-f4-proxy-service-design.md)

## Global Constraints

- 工作分支 `0.30.0-f4` 起自 `898daaf6126e31b19cfba7e63245291870e5c2b3`。保持官方 `0.30.0`，发行任务将维护号由 `3` 改为 `4`。
- 对照 Mihomo `v1.19.34` 的 `0455d0d28c4526937380505153e65a843d8612e8`。用临时目录及环回对端执行诊断与互通用例，密钥与公开节点凭据留在工作树之外。
- Windows x64 GNU 与 Linux x64 GNU 均用 Rust 1.100.1。系统代理、TUN、路由和 DNS 改动在隔离来宾执行。原生、模拟、交叉构建各自留证。
- 改动范围为 meow-rs。保留默认 `/ui` 和 `external-ui`。Clash of Rust 的 GUI、TUI 和 CLI 使用现有入口与本地制品验收，保留其已有编辑。
- 一次一项。目标测试、受影响回归、评审和独立本地提交均通过后，登记完整 SHA 并开始下一项。门槛失败就在本项排查。macOS 在其余功能之后按已批准的延期安排验收。
- [总计划](2026-12-07-meow-f4-implementation.md)规定跨文档顺序、系统环境、证据格式与提交检查。

## Review Focus

- P01–P03 多邻居路由、异构 WireGuard 报文、独立 DNS 均以实际对端计数。
- P04–P06 XHTTP 配对、编号、ALPN 和取消不会改变旧模式。
- P07–P10 VMess 与 Trojan 各自的传输实际交换已认证业务字节。
- P11–P16 内核能力、Realm 令牌、TUIC 模式、Mieru 验证、Snell 旧版各可独立失败。
- P17–P18 H2 CONNECT-IP 与 H3 L4 参数选择提交不同测试并互相回归。

---

## 文件职责

- `crates/meow-config/src/proxy_parser.rs` YAML 与已有协议 option 校验。
- `crates/meow-proxy/src/{wireguard,vless_adapter,vmess,trojan,hysteria,hysteria2,tuic,mieru,snell,masque}` 适配到各已有协议的拨号和会话处理。
- `crates/meow-transport/src/{xhttp,h2,grpc}.rs` 共享并独立验证传输封装。
- `crates/meow-app/tests/f4_outbound_extensions.rs` 驱动真实 meow 入口，沿用测试进程管理，仅将需权限或外部对端用例设为显式忽略。

## 实施任务

### P01 WireGuard 多 peer 与前缀选路

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/wireguard/config.rs` · Modify `crates/meow-proxy/src/wireguard/pump.rs` · Modify `crates/meow-proxy/src/wireguard/adapter.rs` · Create/Test `crates/meow-app/tests/f4_outbound_extensions.rs` · Test `integrations/flclash/tests/process_ipc.rs`

**Interfaces** 消费 proxies.peers 与各自 server、port、public-key、allowed-ips、pre-shared-key、reserved。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `wireguard_uses_longest_prefix_peer_and_preserves_single_peer`，按正常入口组织夹具。断言 `assert_eq!((prefix_24_echo, prefix_32_echo, udp_echo), (b"A", b"B", b"B"))`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions wireguard_uses_longest_prefix_peer_and_preserves_single_peer -- --ignored --exact`。基线预期两个实际 WireGuard peer 在不同 UDP 端点，单 peer 错配或最长前缀未命中。
- [ ] 使各 peer 独立维护握手、endpoint 与 AllowedIPs。覆盖最长前缀、组成员、未知前缀与错 key；使用现有 wireguard_listener 启动两对端。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。在 `process_ipc.rs` 扩展多 peer 样本，并跑 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test process_ipc core_process_forwards_wireguard_tcp_and_udp -- --exact`。记录实际 Core 构建特性和哈希。
- [ ] 运行 `cargo test --locked -p meow-proxy --features wireguard --test wireguard_integration`、`cargo test --locked -p meow-config --features wireguard --test wireguard_config_test` 和真实桥接制品测试。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support wireguard multiple peers"`，登记测试结果、提交 SHA 和下一项。

### P02 WireGuard AmneziaWG 兼容

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/wireguard/config.rs` · Modify `crates/meow-proxy/src/wireguard/pump.rs` · Modify `crates/meow-proxy/src/wireguard/adapter.rs` · Modify `crates/meow-wireguard/src/lib.rs` · Modify `crates/meow-wireguard/src/serialization.rs` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.amnezia-wg-option 的 version 分流、j 特征参数、握手与包类型字段，以固定 Go 版本 WireGuardOption/AmneziaWGOption 为准。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `amneziawg_real_peer_transfers_configured_legacy_and_v3_packets`，按正常入口组织夹具。断言 `assert!(legacy_tcp_udp_ok && v3_tcp_udp_ok && !invalid_header_ranges_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions amneziawg_real_peer_transfers_configured_legacy_and_v3_packets -- --ignored --exact`。基线预期带 AmneziaWG 选项的节点被拒绝或对端收不到有效握手。
- [ ] 用独立 AmneziaWG 对端验证 Go 已有 v1 风格与 version: 3 的非默认特征参数。将构建与状态隔离于新握手 codec。参数矩阵覆盖错误范围、重叠类型域与旧 WireGuard 报文。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-proxy --features wireguard --test wireguard_integration` 与 `cargo test --locked -p meow-wireguard --lib`。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support amneziawg wire variants"`，登记测试结果、提交 SHA 和下一项。

### P03 WireGuard 通过隧道做专用 DNS

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/wireguard/config.rs` · Modify `crates/meow-proxy/src/wireguard/adapter.rs` · Modify `crates/meow-dns/src/resolver.rs` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.remote-dns-resolve: true、dns: [隧道内 DNS]；接收目标域名，WG 对端持有该 DNS。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `wireguard_remote_dns_resolves_destinations_inside_tunnel`，按正常入口组织夹具。断言 `assert_eq!((tunneled_dns_queries, host_dns_queries, echo_reply), (1, 0, b"WG-DNS"))`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions wireguard_remote_dns_resolves_destinations_inside_tunnel -- --ignored --exact`。基线预期节点参数被忽略或目的名称经宿主 DNS 解析。
- [ ] 保留 server 自身 bootstrap，已握手后让节点 resolver 通过 WG IP stack 解析目的地址。覆盖 NXDOMAIN、上游超时及不发送宿主 DNS 请求，同时验证 TCP、UDP。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-proxy --features wireguard --test wireguard_integration` 与 `cargo test --locked -p meow-dns --lib`。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: resolve wireguard destinations through dedicated tunnel dns"`，登记测试结果、提交 SHA 和下一项。

### P04 VLESS XHTTP stream-up

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/vless_adapter.rs` · Modify `crates/meow-transport/src/xhttp.rs` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.network: xhttp，xhttp-opts.mode: stream-up 与固定 path /f4。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `xhttp_stream_up_interops_and_cancels_paired_streams`，按正常入口组织夹具。断言 `assert!(upload_post_open && download_get_open && tcp_echo_ok && !writable_after_stop)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions xhttp_stream_up_interops_and_cancels_paired_streams -- --ignored --exact`。基线预期stream-up 报配置拒绝或 Go 对端没有收到成对上下行。
- [ ] 复用现有流适配，按 Go 会话 ID 配对流式 POST 与 GET，测试同时活动的两会话、错误 path 和半关闭。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-transport --features xhttp --test xhttp_test` 和 `cargo test --locked -p meow-proxy --features vless --test vless_integration`，预期 stream-one 通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support vless xhttp stream-up"`，登记测试结果、提交 SHA 和下一项。

### P05 VLESS XHTTP packet-up

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/vless_adapter.rs` · Modify `crates/meow-transport/src/xhttp.rs` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.network: xhttp，xhttp-opts.mode: packet-up、path: /f4。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `xhttp_packet_up_orders_post_fragments_without_cross_session_leak`，按正常入口组织夹具。断言 `assert_eq!((packet_post_sequence, reply, rejected_unknown_session), (vec![0, 1], b"AB", true))`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions xhttp_packet_up_orders_post_fragments_without_cross_session_leak -- --ignored --exact`。基线预期packet-up 不解析或乱序分片后应用层内容不同。
- [ ] 复用 P04 的会话 ID、取消和下行流，按 Go 约定发送有限大小及序号的上传片段，验证重复、迟到、重启与取消。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-transport --features xhttp --test xhttp_test`、`cargo test --locked -p meow-proxy --features vless --test vless_integration` 及 P04 目标。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support vless xhttp packet-up"`，登记测试结果、提交 SHA 和下一项。

### P06 VLESS XHTTP HTTP/3

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/vless_adapter.rs` · Modify `crates/meow-transport/src/xhttp.rs` · Modify `crates/meow-transport/Cargo.toml` · Modify `crates/meow-proxy/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.xhttp-opts 与 TLS ALPN h3，三种已有 XHTTP 上传模式沿用 P04/P05。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `xhttp_http3_negotiates_quic_and_never_uses_unconfigured_h2`，按正常入口组织夹具。断言 `assert_eq!(observed_alpn, "h3"); assert!(mode_echoes.iter().all(|case| case.ok)); assert!(!bad_ca_connected)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions xhttp_http3_negotiates_quic_and_never_uses_unconfigured_h2 -- --ignored --exact`。基线预期H3 ALPN 不能建立，或 RPC 请求错误地走 H2。
- [ ] 使用现有 QUIC 栈建 HTTP/3 传输，保持 XHTTP framing 与模式。验证明确要求 H3 时不发生未经配置的 H2 降级，H1/H2 路径继续可用。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-transport --features xhttp --test xhttp_test`、`cargo test --locked -p meow-proxy --features vless --test vless_integration` 及 P04/P05 目标。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support vless xhttp over http3"`，登记测试结果、提交 SHA 和下一项。

### P07 VMess HTTP 传输

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/vmess/mod.rs` · Modify `crates/meow-transport/src/httpupgrade.rs` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.network: http，http-opts method/path/headers（使用 Go HTTP 伪装语义，与 httpupgrade 各走自己的入口）。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `vmess_http_uses_go_header_and_path_semantics`，按正常入口组织夹具。断言 `assert_eq!((seen_method, seen_path, reply), ("GET", "/f4", b"VMESS")); assert!(!bad_headers_config_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions vmess_http_uses_go_header_and_path_semantics -- --ignored --exact`。基线预期network: http 当前未选正确传输或对端不能解开首帧。
- [ ] 将 HTTP 请求封装和剥离接入现有 VMess 流前缀，按 Go fixture 读取 path 列表、Host 和自定义头，覆盖 TCP 和 Go 支持的 UDP 封装。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-proxy --features vmess --lib vmess` 与 `cargo test --locked -p meow-transport --features httpupgrade --test httpupgrade_test`。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support vmess http transport"`，登记测试结果、提交 SHA 和下一项。

### P08 VMess HTTP/2 传输

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/vmess/mod.rs` · Modify `crates/meow-transport/src/h2.rs` · Modify `crates/meow-proxy/Cargo.toml` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.network: h2，h2-opts.host: [f4.example.test]、path: /f4。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `vmess_h2_interops_with_configured_authority_and_path`，按正常入口组织夹具。断言 `assert_eq!((authority, wire_path), ("f4.example.test", "/f4")); assert!(tcp_and_udp_echo_ok && !invalid_h2_path_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions vmess_h2_interops_with_configured_authority_and_path -- --ignored --exact`。基线预期h2 不能解析或真实 HTTP/2 路径不匹配。
- [ ] 将已有 H2 传输层用在现有 VMess 加密会话前，保持证书校验和流关闭。使用 Go 对端的控制样本比较多个并行会话。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-transport --features h2 --test h2_test` 与 P07。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support vmess http2 transport"`，登记测试结果、提交 SHA 和下一项。

### P09 VMess gRPC 传输

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/vmess/mod.rs` · Modify `crates/meow-transport/src/grpc.rs` · Modify `crates/meow-proxy/Cargo.toml` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.network: grpc，grpc-opts.grpc-service-name: MeowF4。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `vmess_grpc_dials_configured_service_and_closes_streams`，按正常入口组织夹具。断言 `assert!(grpc_path.starts_with("/MeowF4/")); assert!(tcp_and_udp_echo_ok && !wrong_service_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions vmess_grpc_dials_configured_service_and_closes_streams -- --ignored --exact`。基线预期gRPC 选项被拒绝或 HTTP/2 服务路径不符合 Go 契约。
- [ ] 复用现有 gRPC stream 包装。包含错误 service、消息大小边界和并发取消。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-transport --features grpc --test grpc_test`、`cargo test --locked -p meow-proxy --features vmess --lib vmess` 与 P07/P08。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support vmess grpc transport"`，登记测试结果、提交 SHA 和下一项。

### P10 Trojan gRPC 传输

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/trojan.rs` · Modify `crates/meow-transport/src/grpc.rs` · Modify `crates/meow-proxy/Cargo.toml` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.network: grpc，grpc-opts.grpc-service-name: MeowF4 与既有 Trojan TLS/password。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `trojan_grpc_uses_authentication_and_tcp_udp_framing`，按正常入口组织夹具。断言 `assert!(auth_tcp_ok && auth_udp_ok && !wrong_service_ok && !bad_password_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions trojan_grpc_uses_authentication_and_tcp_udp_framing -- --ignored --exact`。基线预期Trojan gRPC 未识别或只发生 TLS 握手，无有效转发。
- [ ] 将 gRPC 包装挂到 Trojan 既有 TCP/UDP 请求与 TLS 配置上。共用 P09 的 gRPC 调用，验证错误密码及服务名失败。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-proxy --features trojan --test trojan_integration` 与 P09。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support trojan grpc transport"`，登记测试结果、提交 SHA 和下一项。

### P11 Hysteria v1 Linux faketcp

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/hysteria.rs` · Modify `crates/meow-proxy/src/hysteria/carrier.rs` · Modify `crates/meow-proxy/Cargo.toml` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.protocol: faketcp，使用隔离 Linux GNU 有权限的 raw socket 对端。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `hysteria_faketcp_transfers_through_real_carrier_without_udp_fallback`，按正常入口组织夹具。断言 `assert!(tcp_echo_ok && udp_echo_ok && captured_faketcp_frames > 0 && ordinary_udp_fallback_packets == 0)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions hysteria_faketcp_transfers_through_real_carrier_without_udp_fallback -- --ignored --exact`。基线预期faketcp 被拒绝或实际走普通 UDP。
- [ ] 按 Go Hysteria1 faketcp framing 构造平台 carrier 并复用 QUIC 认证调用，校验 CIDR/权限与其他平台明确不可用。启动 stock Hysteria1 的 faketcp 测试端，验证拆除网络资源。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-app --test hysteria_outbound`，预期普通 UDP 模式通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support linux hysteria faketcp carrier"`，登记测试结果、提交 SHA 和下一项。

### P12 Hysteria2 Realm 出站

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/hysteria2_adapter.rs` · Modify `crates/meow-proxy/src/hysteria2/config.rs` · Modify `crates/meow-proxy/src/hysteria2/client.rs` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.realm-opts.enable/server-url/token/realm-id/stun-servers；普通 Hysteria2 连接保留已有路径。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `hysteria2_realm_discovers_peer_and_rejects_bad_tokens`，按正常入口组织夹具。断言 `assert!(realm_tcp_ok && realm_udp_ok && contact_seen_at_local_realm && !bad_token_connected)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions hysteria2_realm_discovers_peer_and_rejects_bad_tokens -- --ignored --exact`。基线预期realm-opts 被忽略或连接直接跳到静态端点。
- [ ] 建立隔离 Realm/STUN 和 Go 监听器，用控制平面解析端点后建立现有 QUIC 会话。覆盖损坏端点、过期 token、证书不匹配和普通非 Realm 用户。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-proxy --features hysteria2 --test hysteria2_integration` 与 `cargo test --locked -p meow-proxy --features hysteria2 --test hysteria2_bootstrap_reentry`。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support hysteria2 realm discovery"`，登记测试结果、提交 SHA 和下一项。

### P13 TUIC UDP-over-stream

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/tuic.rs` · Modify `crates/meow-proxy/src/tuic/transport.rs` · Modify `crates/meow-proxy/src/tuic/packet.rs` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.udp-over-stream: true、udp-over-stream-version 与 udp-relay-mode 分开；在 Go v1.19.34 可用版本下分别验收。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `tuic_udp_over_stream_interops_with_go_supported_uot_versions`，按正常入口组织夹具。断言 `assert_eq!(multi_destination_echoes, [b"A", b"B"]); assert!(uos_stream_seen && !illegal_version_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions tuic_udp_over_stream_interops_with_go_supported_uot_versions -- --ignored --exact`。基线预期uot 选项未生效，或仍使用原生 QUIC datagram。
- [ ] 把 UoT 封装接到 TUIC 认证 stream，保留关联 ID、地址和会话回收。覆盖 Go 默认版本、Go 支持的显式各版本、多目的地和关闭后的统计。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-app --test tuic_outbound` 和 `cargo test --locked -p meow-listener --test socks5_udp_user`。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support tuic udp over stream"`，登记测试结果、提交 SHA 和下一项。

### P14 Mieru traffic-pattern

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/mieru.rs` · Modify `crates/meow-proxy/src/mieru/wire.rs` · Modify `crates/meow-proxy/src/mieru/session.rs` · Modify `crates/meow-proxy/src/mieru/carrier.rs` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.traffic-pattern 使用 Go mierutp.Decode 正向样本、错误编码和越界值。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `mieru_traffic_pattern_round_trips_via_reference_peer`，按正常入口组织夹具。断言 `assert!(pattern_tcp_ok && pattern_udp_ok && captured_pattern_matches && !bad_pattern_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions mieru_traffic_pattern_round_trips_via_reference_peer -- --ignored --exact`。基线预期配置被忽略或启用模式后与 Go 对端不能互通。
- [ ] 将 pattern 编码验证与会话 carrier 绑定，使用固定测试向量确认型式改变及 Go 服务器仍解出原始业务数据。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-app --test mieru_outbound`，预期无 pattern 的配置通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support mieru traffic pattern profiles"`，登记测试结果、提交 SHA 和下一项。

### P15 Snell v1 TCP

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/snell/cipher.rs` · Modify `crates/meow-proxy/src/snell/protocol.rs` · Modify `crates/meow-proxy/src/snell/adapter.rs` · Modify `crates/meow-proxy/src/snell/mod.rs` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.version: 1 与 psk，遵守 Go v1 不声明 UDP。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `snell_v1_interops_and_reports_tcp_only`，按正常入口组织夹具。断言 `assert!(v1_tcp_echo_ok && !v1_udp_advertised && !bad_psk_connected)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions snell_v1_interops_and_reports_tcp_only -- --ignored --exact`。基线预期协议版本不支持或实际 v1 握手失败。
- [ ] 从已有 Snell frame/cipher 入口添加 Go v1 legacy codec，使用固定 Snell v1 本地服务或运行 Go 兼容 fixture 验证 TCP。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-proxy --features snell --test snell_integration`，预期 v3/v4/v6 原回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support snell v1 tcp forwarding"`，登记测试结果、提交 SHA 和下一项。

### P16 Snell v2 TCP 和连接复用

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/snell/cipher.rs` · Modify `crates/meow-proxy/src/snell/protocol.rs` · Modify `crates/meow-proxy/src/snell/adapter.rs` · Modify `crates/meow-proxy/src/snell/pool.rs` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.version: 2 与 P15 legacy codec，沿用 Go v2 的 TCP-only 和连接复用结束标记。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `snell_v2_reuses_connection_after_go_compatible_end_frame`，按正常入口组织夹具。断言 `assert_eq!(successful_echoes, 2); assert_eq!(live_transport_creates, 1); assert!(bad_frame_closed_transport)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions snell_v2_reuses_connection_after_go_compatible_end_frame -- --ignored --exact`。基线预期版本不支持或每请求重连且 Go v2 复用行为不正确。
- [ ] 独立启用 v2 结束/池化语义，使用可控对端验证数据不跨逻辑会话，错误 frame 销毁物理连接，UDP 能力与 Go 保持一致。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-proxy --features snell --test snell_integration` 与 P15。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support snell v2 tcp stream reuse"`，登记测试结果、提交 SHA 和下一项。

### P17 MASQUE H2 CONNECT-IP

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/masque/config.rs` · Modify `crates/meow-proxy/src/masque/driver.rs` · Modify `crates/meow-proxy/src/masque/wire.rs` · Modify `crates/meow-proxy/src/masque/adapter.rs` · Modify `crates/meow-proxy/Cargo.toml` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.network: h2 与 uri/path、TLS SNI、CONNECT-IP capsule；沿用当前密钥和地址配置。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `masque_h2_connect_ip_transfers_over_capsules`，按正常入口组织夹具。断言 `assert_eq!(negotiated_alpn, "h2"); assert!(tcp_echo_ok && udp_echo_ok && !bad_capsule_connect_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions masque_h2_connect_ip_transfers_over_capsules -- --ignored --exact`。基线预期h2 未支持或握手后没有 CONNECT-IP 数据。
- [ ] 将现有 IP 隧道接口与经 HTTP/2 的 capsule stream 连接，对照 Go transport/masque 的 H2 用例。保留 H3 默认与包大小约束。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-proxy --features masque --lib masque`，预期当前 H3 CONNECT-IP 通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support masque connect-ip over http2"`，登记测试结果、提交 SHA 和下一项。

### P18 MASQUE h3-l4proxy

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-proxy/src/masque/config.rs` · Modify `crates/meow-proxy/src/masque/driver.rs` · Modify `crates/meow-proxy/src/masque/wire.rs` · Modify `crates/meow-proxy/src/masque/adapter.rs` · Test `crates/meow-app/tests/f4_outbound_extensions.rs`

**Interfaces** 消费 proxies.network: h3-l4proxy，复用既有 H3 认证和拥塞参数。沿用 ProxyAdapter::dial_tcp / dial_udp；由客户端对端观察握手与数据。

- [ ] 增加 `masque_h3_l4proxy_routes_tcp_and_udp_with_reference_peer`，按正常入口组织夹具。断言 `assert!(l4_tcp_echo_ok && l4_udp_echo_ok && !connect_ip_mode_seen && !bad_target_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_outbound_extensions masque_h3_l4proxy_routes_tcp_and_udp_with_reference_peer -- --ignored --exact`。基线预期不识别 network 值或误选 CONNECT-IP。
- [ ] 遵循 Go L4Client 的 TCP/UDP 请求格式与权限，验证多个目标、错误目标状态和取消后会话清理，保留 P17 及 H3 CONNECT-IP。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。总计划中的对端夹具需运行且通过，进程无可用对端时报错。
- [ ] 运行 `cargo test --locked -p meow-proxy --features masque --lib masque` 与 P17。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: support masque h3 l4proxy forwarding"`，登记测试结果、提交 SHA 和下一项。
