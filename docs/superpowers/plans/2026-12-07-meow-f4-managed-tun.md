# f4 托管进程网络与 TUN Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task in the current session. Steps use checkbox syntax for tracking.

**Goal** 在真实隔离环境中验证托管 DNS 和平台 TUN，补齐高级路由并记录每个平台实际数据路径。

**Architecture** 沿用 TunListener、守卫生命周期、系统平台适配及现有 raw config 入口。改变系统资源前采集快照，候选先验证，再使用同一生命周期清理成功和失败路径。

**Tech Stack** Linux netns/netlink/nftables/systemd-resolved、Windows GNU/Wintun、macOS utun、lwIP、当前 system TCP 路径。

**Spec** [meow-rs 0.30.0-f4 代理服务基座设计](../specs/2026-12-07-meow-f4-proxy-service-design.md)

## Global Constraints

- 工作分支 `0.30.0-f4` 起自 `898daaf6126e31b19cfba7e63245291870e5c2b3`。保持官方 `0.30.0`，发行任务将维护号由 `3` 改为 `4`。
- 对照 Mihomo `v1.19.34` 的 `0455d0d28c4526937380505153e65a843d8612e8`。用临时目录及环回对端执行诊断与互通用例，密钥与公开节点凭据留在工作树之外。
- Windows x64 GNU 与 Linux x64 GNU 均用 Rust 1.100.1。系统代理、TUN、路由和 DNS 改动在隔离来宾执行。原生、模拟、交叉构建各自留证。
- 改动范围为 meow-rs。保留默认 `/ui` 和 `external-ui`。Clash of Rust 的 GUI、TUI 和 CLI 使用现有入口与本地制品验收，保留其已有编辑。
- 一次一项。目标测试、受影响回归、评审和独立本地提交均通过后，登记完整 SHA 并开始下一项。门槛失败就在本项排查。macOS 在其余功能之后按已批准的延期安排验收。
- [总计划](2026-12-07-meow-f4-implementation.md)规定跨文档顺序、系统环境、证据格式与提交检查。

## Review Focus

- T01/T02 回滚检查采用来宾实际状态，即使守卫中途失败也复原此前存在的 DNS 与路由。
- T03–T05 严格路由或 nftables 保留外部表，并保护上游绕行与双栈失败语义。
- T06–T09 动态规则集、接口、UID 和端口组合产生实际转发差异并保留未匹配流量。
- T10/T11 更换默认出口后不会递归，DNS TCP 与 UDP 在精确目标下都命中。
- T12/T13 配置名和实际 TCP/UDP 后端可核对，macOS 恢复证据注明架构与权限。

---

## 文件职责

- `crates/meow-config/src/{raw,lib}.rs` 校验 TUN 字段、兼容输入，向现有设备配置传递值。
- `crates/meow-listener/src/tun/{mod,device,route,policy_route,system,outbound_binding}.rs` 设备、选路与平台资源守卫。
- `crates/meow-listener/src/tun/{dns,dns_tcp,local_dns,udp,windows_device,windows_dns_native,wintun}.rs` DNS 应用与还原、平台句柄、数据分发。
- `crates/meow-app/src/main.rs` 托管模式将可信工具路径、TUN UI/API 开关传入同一运行时。
- `crates/meow-app/tests/f4_tun.rs` 特权用例显式忽略，测试程序收集基线、办理回显并验证清理。
- `integrations/flclash/tests/{tun_routes,windows_dns}.rs` 既有 Core 实测回归。

## 实施任务

### T01 管理 Linux TUN 的 per-link DNS

**Files** Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/tun/dns.rs` · Modify `crates/meow-listener/src/tun/local_dns.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Create/Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 C04 --managed-desktop；在 Linux 接受宿主固定的绝对 --tun-resolvectl 路径，使用 DnsGuard 生命周期。

- [ ] 增加 `managed_linux_link_dns_rolls_back_on_failure_and_exit`，按正常入口组织夹具。断言 `assert_eq!(while_enabled.dns_link, fixture_dns)`、`assert_eq!(normal_exit, baseline)`、`assert_eq!(after_second_write_fails, baseline)`、`assert_eq!(guest_resolv_conf_after, guest_resolv_conf_before)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun managed_linux_link_dns_rolls_back_on_failure_and_exit -- --ignored --exact`。基线预期缺少托管启动参数、退回到全局 DNS 或失败后 link 残留。
- [ ] 将启动参数连到现有 resolver 命令路径。逐步设置 link DNS、默认路由域等值，失败撤销部分进度，正常关闭恢复。测试使用真实 systemd-resolved，并通过只在测试内选择的命令夹具让第二个操作失败。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。在有 systemd-resolved 的隔离 Linux 来宾从管理员终端运行。保存 resolvectl、ip 和 resolv.conf 快照。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test`、`cargo test --locked -p meow-config --test named_tun_config_test` 和 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes --no-run --message-format=json` 后把 tun_routes 的 executable 传给 `sudo bash integrations/flclash/tests/support/run_linux_tun.sh <executable>`，预期实际 DNS、路由与 TCP/UDP 转发回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: restore managed linux tun link dns"`，登记测试结果、提交 SHA 和下一项。

### T02 托管 Windows 选用受控 Wintun 并实测恢复

**Files** Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/tun/wintun.rs` · Modify `crates/meow-listener/src/tun/windows_device.rs` · Modify `crates/meow-listener/src/tun/windows_dns_native.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 C04 托管开关和现有 Wintun 载入路径。以隔离 Windows x64 GNU 中部署的对应制品触发实际适配器及 DNS 路径。

- [ ] 增加 `managed_windows_uses_packaged_wintun_and_restores_dns_routes`，按正常入口组织夹具。断言 `assert!(trusted_wintun_transferred_tcp_and_udp)`、`assert!(!unapproved_dll_loaded)`、`assert_eq!(disabled_snapshot, baseline)`、`assert_eq!(failed_setup_snapshot, baseline)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun managed_windows_uses_packaged_wintun_and_restores_dns_routes -- --ignored --exact`。基线预期托管入口无法锁定相邻已验产品 DLL 或早期失败未清理。
- [ ] 复用或从 f3 补丁移植 require_packaged_wintun，同目录固定来源，覆盖 DLL 缺失与受控搜索路径。用真实适配器完成启动、TCP/UDP、关闭及注入一次 DNS/路由设置失败后恢复。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 从隔离 Windows x64 管理员终端运行。记录 Wintun 制品哈希及 Get-NetRoute/Get-DnsClientServerAddress 前后差异。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test`、`cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes windows_tun::windows_tun_routes_and_restore -- --ignored --exact` 与 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test windows_dns`，预期原 Windows DNS 和 TUN 行为通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: constrain managed wintun loading and verify teardown"`，登记测试结果、提交 SHA 和下一项。

### T03 Linux strict-route

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Modify `crates/meow-listener/src/tun/policy_route.rs` · Modify `crates/meow-listener/src/tun/route.rs` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 tun.strict-route: true，应用到 TUN 启动与 PUT/PATCH 导致的配置变更；复用 Linux 路由 guard。

- [ ] 增加 `strict_route_linux_keeps_uplink_exemption_and_restores_rules`，按正常入口组织夹具。断言 `assert_eq!(strict_target_echo, b"VIA-TUN")`、`assert_eq!(uplink_echo, b"UPLINK")`、`assert!(!unexpected_ipv6_bypass)`、`assert_eq!(routing_snapshot_after, routing_snapshot_before)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun strict_route_linux_keeps_uplink_exemption_and_restores_rules -- --ignored --exact`。基线预期strict-route 被忽略或出站回环。
- [ ] 按 Go 的路由优先级测试已存在 IP rules、已启用 auto-route 和 IPv6。上游绕行、替换失败及关停解除仅本进程拥有的规则。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。在隔离 Linux netns 比对 ip -j rule 和各 table 路由。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test`、`cargo test --locked -p meow-config --test named_tun_config_test` 和 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes --no-run --message-format=json` 后把 tun_routes 的 executable 传给 `sudo bash integrations/flclash/tests/support/run_linux_tun.sh <executable>`，预期原路由范围、DNS 和恢复回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: enforce strict tun routing on linux"`，登记测试结果、提交 SHA 和下一项。

### T04 Windows strict-route

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Modify `crates/meow-listener/src/tun/route.rs` · Modify `crates/meow-listener/src/tun/windows_device.rs` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 T02 守卫及 T03 定义的字段，按 Windows v1.19.34 平台路由选择与 DNS 约束作为验收。

- [ ] 增加 `strict_route_windows_beats_competing_routes_and_restores_state`，按正常入口组织夹具。断言 `assert_eq!(routed_echo, b"VIA-WINTUN")`、`assert_eq!(excluded_route_echo, b"UPLINK")`、`assert_eq!(snapshot_after_exit, baseline)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun strict_route_windows_beats_competing_routes_and_restores_state -- --ignored --exact`。基线预期strict-route 没有影响实际 Windows 选路。
- [ ] 以存在其他默认路由的隔离来宾检查生效路由、非 TUN 上游、更新失败、正常退出。保留 T02 的 DLL 限制和资源归属。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。在隔离 Windows GNU 来宾保存实际转发及基线快照。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test` 与 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes windows_tun::windows_tun_routes_and_restore -- --ignored --exact`，预期目前 Windows 专项通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: enforce strict tun routing on windows"`，登记测试结果、提交 SHA 和下一项。

### T05 Linux TUN auto-redirect

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Modify `crates/meow-listener/src/tun/policy_route.rs` · Modify `crates/meow-listener/src/lib.rs` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 tun.auto-redirect、auto-redirect-input-mark: 4101、auto-redirect-output-mark: 4102 及 auto-redirect-iproute2-fallback-rule-index。

- [ ] 增加 `linux_auto_redirect_installs_owned_rules_and_forwards_both_families`，按正常入口组织夹具。断言 `assert!(tcp_capture_ok && udp_capture_ok)`、`assert_eq!(observed_mark, 4101)`、`assert!(existing_nft_table_unchanged)`、`assert!(!owned_nft_table_after_exit)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun linux_auto_redirect_installs_owned_rules_and_forwards_both_families -- --ignored --exact`。基线预期auto-redirect 未装载实际规则，或规则在退出后残留。
- [ ] 与现有 nftables 路由能力共用平台能力检测和拥有资源清理。先验证启用前提与 mark 冲突，再原子发布规则。覆盖重复启动、故障回滚和已有 nftables 表。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。在隔离 Linux 命名空间登记实际 nft 与 ip rule 变化、转发和撤销。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test`、`cargo test --locked -p meow-config --test named_tun_config_test` 和 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes --no-run --message-format=json` 后把 tun_routes 的 executable 传给 `sudo bash integrations/flclash/tests/support/run_linux_tun.sh <executable>`，预期未启用 auto-redirect 的路径原样通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: apply linux auto redirect for tun in owned nftables rules"`，登记测试结果、提交 SHA 和下一项。

### T06 TUN 路由从规则 provider 动态更新

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-listener/src/tun/policy_route.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Modify `crates/meow-config/src/rule_provider_refresh.rs` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 T05 与 route-address-set、route-exclude-address-set provider 名列表。将有效的 IPv4/IPv6 CIDR 选路快照交给现有 RouteGuard。

- [ ] 增加 `tun_route_sets_refresh_without_losing_previous_routes`，按正常入口组织夹具。断言 `assert_eq!(before_hit, "TUN")`、`assert_eq!(after_provider_swap, "UPLINK")`、`assert_eq!(new_peer_route, "TUN")`、`assert_eq!(after_bad_update, last_good_routes)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun tun_route_sets_refresh_without_losing_previous_routes -- --ignored --exact`。基线预期route-address-set 或 route-exclude-address-set 不被消费。
- [ ] 在 provider 成功刷新时事务更新被引用的内核集合。对未知 provider、非 IP 条目、排除优先、首次载入及刷新失败给出明确反馈。文档保留不同平台的实际能力。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 实际检查 IP 集合和刷新前后 TCP/UDP 路径。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test`、`cargo test --locked -p meow-config --test named_tun_config_test`、`cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes --no-run --message-format=json` 后把 tun_routes 的 executable 传给 `sudo bash integrations/flclash/tests/support/run_linux_tun.sh <executable>` 与 `cargo test --locked -p meow-app --test offline_config_test`，预期既有 provider 和路由热更通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: update linux tun route sets from rule providers"`，登记测试结果、提交 SHA 和下一项。

### T07 TUN 按入流接口选择

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-listener/src/tun/policy_route.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 T05 Linux 路由和 include-interface、exclude-interface 名列表，约束 TUN 接收选择。

- [ ] 增加 `tun_interface_rules_choose_between_real_vlan_or_veth_inputs`，按正常入口组织夹具。断言 `assert_eq!(included_echo_source, via_tun)`、`assert_eq!(excluded_echo_source, bypass)`、`assert_eq!(after_exit, baseline_rules)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun tun_interface_rules_choose_between_real_vlan_or_veth_inputs -- --ignored --exact`。基线预期include-interface / exclude-interface 没有影响实际入流。
- [ ] 以隔离环境的两条 veth 做计数，核对空白列表和重叠列表按 Go 规则处理。未知或不支持平台给稳定错误，系统默认接口检测不受默认配置影响。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test`、`cargo test --locked -p meow-config --test named_tun_config_test` 和 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes --no-run --message-format=json` 后把 tun_routes 的 executable 传给 `sudo bash integrations/flclash/tests/support/run_linux_tun.sh <executable>`，预期无过滤器时路由行为通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: filter linux tun traffic by ingress interface"`，登记测试结果、提交 SHA 和下一项。

### T08 Linux TUN 按 UID 和范围过滤

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-listener/src/tun/policy_route.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 include-uid、include-uid-range、exclude-uid、exclude-uid-range。夹具 UID 22002、22003，使用无特权子进程套接字。

- [ ] 增加 `tun_uid_filters_distinguish_inclusive_range_and_exclusion`，按正常入口组织夹具。断言 `assert_eq!(uid_22002_path, "TUN")`、`assert_eq!(uid_22003_path, "UPLINK")`、`assert!(!malformed_uid_range_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun tun_uid_filters_distinguish_inclusive_range_and_exclusion -- --ignored --exact`。基线预期UID 列表和范围被警告后忽略。
- [ ] 对照 Go 范围分隔符及交集语义，利用内核 owner UID 观测本机出流，保持无 UID 元数据的转发流路径。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test`、`cargo test --locked -p meow-config --test named_tun_config_test` 和 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes --no-run --message-format=json` 后把 tun_routes 的 executable 传给 `sudo bash integrations/flclash/tests/support/run_linux_tun.sh <executable>`，预期同一环境现有入流规则通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: filter linux tun traffic by uid and uid range"`，登记测试结果、提交 SHA 和下一项。

### T09 Linux TUN 按源目的端口排除

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-listener/src/tun/policy_route.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 exclude-src-port、exclude-src-port-range、exclude-dst-port、exclude-dst-port-range。覆盖 15001 和 15010–15011。

- [ ] 增加 `tun_port_filters_apply_to_tcp_and_udp_with_inclusive_ranges`，按正常入口组织夹具。断言 `assert_eq!(selected_tcp_path, "TUN")`、`assert_eq!(selected_udp_path, "TUN")`、`assert_eq!(excluded_src_and_dst, ["UPLINK", "UPLINK"])`、`assert!(!invalid_range_config_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun tun_port_filters_apply_to_tcp_and_udp_with_inclusive_ranges -- --ignored --exact`。基线预期配置 exclude-* 后同端口依旧被接管。
- [ ] 把校验后的端口集合并入 T05 的 Linux 策略，按 TCP、UDP、源、目的和组合模式验证边界与反向范围。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test`、`cargo test --locked -p meow-config --test named_tun_config_test` 和 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes --no-run --message-format=json` 后把 tun_routes 的 executable 传给 `sudo bash integrations/flclash/tests/support/run_linux_tun.sh <executable>`，预期不带端口过滤的 DNS 和 TUN 路由通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: exclude configured transport ports from linux tun"`，登记测试结果、提交 SHA 和下一项。

### T10 跟随活跃默认出口变化

**Files** Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/tun/outbound_binding.rs` · Modify `crates/meow-listener/src/tun/route.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 tun.auto-detect-interface 与当前 EarlyOutboundBinding 和 TunListener。已有连接维持既有绑定，新拨号使用新的受信出口。

- [ ] 增加 `tun_auto_detect_tracks_uplink_changes_without_recursion`，按正常入口组织夹具。断言 `assert_eq!(first_dial_interface, "f4-a")`、`assert_eq!(second_dial_interface, "f4-b")`、`assert_eq!(existing_conn_reply, b"OPEN")`、`assert!(!dial_seen_on_tun_itself)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun tun_auto_detect_tracks_uplink_changes_without_recursion -- --ignored --exact`。基线预期auto-detect-interface 只在启动取值或切换后走 TUN 本身。
- [ ] 复用平台路由通知和有界合并逻辑，启停时移除监听。Linux/Windows 用两实际入口切换，并覆盖默认路由暂缺与短时间重复切换。macOS 实例放 T13 记录。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 Windows/Linux 均运行此目标，分别保存两条实际连接的出口。
- [ ] 运行 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes --no-run --message-format=json` 后把 tun_routes 的 executable 传给 `sudo bash integrations/flclash/tests/support/run_linux_tun.sh <executable>` 和 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes windows_tun::windows_tun_routes_and_restore -- --ignored --exact`，预期原出口及路由回滚通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: refresh tun outbound binding on default route changes"`，登记测试结果、提交 SHA 和下一项。

### T11 DNS hijack 匹配具体地址和传输

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Modify `crates/meow-listener/src/tun/dns_tcp.rs` · Modify `crates/meow-listener/src/tun/udp.rs` · Modify `crates/meow-listener/src/tun/local_dns.rs` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 tun.dns-hijack 中 Go 支持的显式 ip:port、tcp://ip:port、udp://ip:port 与 any 形式。对 named tun 和顶层 TUN 共用匹配条件。

- [ ] 增加 `tun_dns_hijack_matches_explicit_address_and_transport`，按正常入口组织夹具。断言 `assert_eq!(udp_answer, fixture_dns_answer)`、`assert_eq!(tcp_answer, fixture_dns_answer)`、`assert_eq!(unmatched_target_reply, original_destination_reply)`、`assert!(!invalid_target_accepted)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun tun_dns_hijack_matches_explicit_address_and_transport -- --ignored --exact`。基线预期配置语法被降级为 any:53，特定 TCP/UDP 目标无法区分。
- [ ] 将布尔开关扩展成保有原传输及地址的匹配表，尽早应用于已有 DNS 分流。在真实包路径分别验证 192.0.2.53:15353、同端口其他地址、IPv6 和没有劫持规则。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 按 GNU 发布平台分别记录 TCP/UDP 应答与未命中目标。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test`、`cargo test --locked -p meow-config --test named_tun_config_test`、`cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes --no-run --message-format=json` 后把 tun_routes 的 executable 传给 `sudo bash integrations/flclash/tests/support/run_linux_tun.sh <executable>` 与 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes windows_tun::windows_tun_routes_and_restore -- --ignored --exact`，预期默认 any:53 和系统 DNS 恢复通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: match configured tun dns hijack endpoints"`，登记测试结果、提交 SHA 和下一项。

### T12 校验并公开实际 TUN 堆栈映射

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-api/src/routes.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Modify `crates/meow-listener/src/tun/system.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费现有 TunStack 选择与运行时启动结果。控制器 /configs 保留 tun.stack 请求名并增加只读 tun.effective-tcp-stack 与 tun.effective-udp-stack。

- [ ] 增加 `tun_reports_requested_stack_and_actual_tcp_udp_backends`，按正常入口组织夹具。断言 `assert_eq!(lwip_tcp_backend, "lwip")`、`assert_eq!(gvisor_alias_tcp_backend, "lwip")`、`assert_eq!(system_tcp_backend, effective_platform_tcp_backend)`、`assert_eq!(udp_backend, "lwip")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun tun_reports_requested_stack_and_actual_tcp_udp_backends -- --ignored --exact`。基线预期配置结果只显示请求名或没有有效 TCP/UDP 后端字段。
- [ ] 在当前 CLI/API 入口报告已验证的 system、mixed、lwip 及现有 gvisor 和旧拼写映射。把实际走内核 TCP 与 lwIP UDP 的证据写入兼容文档。保留 named tun、现有别名与合法旧值。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test`、`cargo test --locked -p meow-config --test named_tun_config_test`、`cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes --no-run --message-format=json` 后把 tun_routes 的 executable 传给 `sudo bash integrations/flclash/tests/support/run_linux_tun.sh <executable>` 与 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test tun_routes windows_tun::windows_tun_routes_and_restore -- --ignored --exact`，预期各平台匹配实际数据路径。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: report effective tun tcp and udp stacks"`，登记测试结果、提交 SHA 和下一项。

### T13 macOS utun 严格路由和 DNS 恢复

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-listener/src/tun/device.rs` · Modify `crates/meow-listener/src/tun/route.rs` · Modify `crates/meow-listener/src/tun/dns.rs` · Modify `crates/meow-listener/src/tun/mod.rs` · Modify `docs/mihomo-api-compatibility.md` · Test `crates/meow-app/tests/f4_tun.rs`

**Interfaces** 消费 T01/T02 守卫、T10 出口跟踪、T11 DNS 匹配和 T12 堆栈输出。CLI 和托管宿主各自验证其持有的 DNS 资源。

- [ ] 增加 `macos_utun_restores_routes_and_dns_after_exit_and_failed_apply`，按正常入口组织夹具。断言 `assert!(tcp_echo_ok && udp_echo_ok)`、`assert_eq!(strict_route_result, "VIA-UTUN")`、`assert_eq!(route_dns_after_exit, baseline)`、`assert_eq!(route_dns_after_failed_setup, baseline)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_tun macos_utun_restores_routes_and_dns_after_exit_and_failed_apply -- --ignored --exact`。基线预期原生严格路由、失败还原或托管 DNS 所有权至少一项缺证。
- [ ] 使用管理员权限的隔离 macOS 来宾，先抓取实际 utun、scutil --dns、netstat -rn 快照。模拟安装中途失败并验证正常退出和失败恢复，保留托管宿主掌管 DNS 的约定。将 Apple Silicon、Intel 原生及交叉编译分项登记。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 以用户后续提供的隔离来宾开始。缺少架构的原生环境时保持对应证据待验。参见总计划的延期门槛。
- [ ] 运行 `cargo test --locked -p meow-config --test tun_config_test`、`cargo test --locked -p meow-config --test named_tun_config_test` 与可用架构的原生目标运行，预期退出的系统状态恢复。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: verify and restore macos utun network state"`，登记测试结果、提交 SHA 和下一项。
