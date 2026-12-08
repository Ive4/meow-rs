# f4 配置、托管与控制器 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task in the current session. Steps use checkbox syntax for tracking.

**Goal** 修复配置生效和控制器行为，验证独立运行和 Clash of Rust 托管时使用同一内核入口。

**Architecture** 配置解析阶段建立实际可用的节点与组。控制器复用现有候选配置、监听重载、认证和连接统计，在事务边界内提交状态。

**Tech Stack** Serde、Axum、Tokio、现有 meow CLI、Clash of Rust 集成测试。

**Spec** [meow-rs 0.30.0-f4 代理服务基座设计](../specs/2026-12-07-meow-f4-proxy-service-design.md)

## Global Constraints

- 工作分支 `0.30.0-f4` 起自 `898daaf6126e31b19cfba7e63245291870e5c2b3`。保持官方 `0.30.0`，发行任务将维护号由 `3` 改为 `4`。
- 对照 Mihomo `v1.19.34` 的 `0455d0d28c4526937380505153e65a843d8612e8`。用临时目录及环回对端执行诊断与互通用例，密钥与公开节点凭据留在工作树之外。
- Windows x64 GNU 与 Linux x64 GNU 均用 Rust 1.100.1。系统代理、TUN、路由和 DNS 改动在隔离来宾执行。原生、模拟、交叉构建各自留证。
- 改动范围为 meow-rs。保留默认 `/ui` 和 `external-ui`。Clash of Rust 的 GUI、TUI 和 CLI 使用现有入口与本地制品验收，保留其已有编辑。
- 一次一项。目标测试、受影响回归、评审和独立本地提交均通过后，登记完整 SHA 并开始下一项。门槛失败就在本项排查。macOS 在其余功能之后按已批准的延期安排验收。
- [总计划](2026-12-07-meow-f4-implementation.md)规定跨文档顺序、系统环境、证据格式与提交检查。

## Review Focus

- C01/C02 在成员同名、过滤掉首个候选或 provider 刷新时，路由仍指向有效成员。
- C03–C06 在授权路径、age 密文、错误 payload 和缺失资源之间切换时，成功路径可用，原运行态和密文可恢复。
- C07 预绑定一个端口失败时，另外两个端口、既有流和模式也保持原运行值。
- C08–C11 托管配置不能通过符号链接、环境变量、外部进程或提前退出越过宿主边界。
- C13–C16 未授权请求、换证失败、未支持 socket 标记及多层 provider 归因均有可观察结果。

---

## 文件职责

- `crates/meow-config/src/{lib,raw,proxy_parser,proxy_provider,safe_path,geodata}.rs` 配置成员、预检查、资源约束。
- `crates/meow-api/src/{routes,tcp_listeners,endpoint}.rs` 重载事务、监听、TLS、DoH 与控制器反馈。
- `crates/meow-app/src/main.rs` 启动来源、资源范围、进程生命周期。
- `crates/meow-common/src/adapter.rs` 与 `crates/meow-tunnel/src/{tunnel,statistics}.rs` 按运行时选择记录连接归因。
- `crates/meow-app/tests/f4_control.rs` 使用真实 meow 子进程及环回控制器和回显服务。扩展同一夹具供本计划的后续任务使用。
- `crates/meow-api/tests/api_test.rs` 已有控制器路由的回归覆盖。

## 实施任务

### C01 合并静态与 provider 组成员

**Files** Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-config/src/lib.rs` · Create/Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 parse_proxy_group_inner 中已有静态节点、use 与 provider 列表，产出 /proxies/PICK 的 all 字段及运行时组成员。

- [ ] 增加 `group_include_all_keeps_static_and_dynamic_members`，按正常入口组织夹具。断言 `assert_eq!(members, ["LOCAL-HTTP", "PROVIDER-HTTP"])`、`assert_eq!(proxied_response, b"LOCAL")`、`assert_eq!(members_after_refresh, ["LOCAL-HTTP", "PROVIDER-NEW"])`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control group_include_all_keeps_static_and_dynamic_members -- --exact`。基线预期组缺失或 members 缺少 LOCAL-HTTP。
- [ ] 按 v1.19.34 合并 include-all、显式 proxies/use 和两个独立 include-all-* 开关。以 Go 同名样本固定去重优先级，验证 filter、exclude-filter 与刷新排序。首个用例增加启动临时 meow 子进程和退出清理的测试夹具。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 及 `cargo test --locked -p meow-api --test api_test`，预期既有重载及控制器行为通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: merge static and provider proxy group members"`，登记测试结果、提交 SHA 和下一项。

### C02 加载 inline proxy provider

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/proxy_provider.rs` · Modify `crates/meow-config/src/lib.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 C01 组构造器和现有 proxy adapter 解析，接收 proxy-providers.P.type: inline 与 payload: [节点对象]。

- [ ] 增加 `inline_provider_filters_and_routes_payload`，按正常入口组织夹具。断言 `assert!(provider_members.contains(&"EMBEDDED"))`、`assert_eq!(proxied_response, b"INLINE")`、`assert_eq!(bad_reload_status, 400)`、`assert_eq!(response_after_failure, b"INLINE")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control inline_provider_filters_and_routes_payload -- --exact`。基线预期provider 类型未创建或 EMBEDDED 不可选。
- [ ] 在 RawProxyProvider 中接收节点列表，以内存来源接到当前 provider 过滤、健康检查与代理组更新路径。拒绝缺少列表、重复名称和无效节点导致的空有效候选，保持 file/http 下原缓存与 age 路径。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test offline_config_test` 和 `cargo test --locked -p meow-config --lib`，预期已有 provider 来源通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: load inline proxy provider payloads"`，登记测试结果、提交 SHA 和下一项。

### C03 在配置预检报告已声明但失效的目标

**Files** Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-api/src/routes.rs` · Modify `crates/meow-app/src/main.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 C01/C02 解析得到的声明名称及有效 provider/组，供 meow -t 与控制器候选配置校验共同调用。

- [ ] 增加 `preflight_names_broken_declared_rule_target`，按正常入口组织夹具。断言 `assert!(!config_test.status.success())`、`assert!(stderr.contains("rules[0]") && stderr.contains("PICK"))`、`assert_eq!(reload_status, 400)`、`assert_eq!(current_reply, b"OLD")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control preflight_names_broken_declared_rule_target -- --exact`。基线预期解析警告后接受配置或诊断缺少实际目标。
- [ ] 在配置进入监听与路由之前定位已声明但未加载的 provider、空失效组和引用它们的规则索引。保留无关老配置在当前 strict 设置下的行为。试验 -t、冷启动、热更及一个依旧有效的空刷新窗口。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test offline_config_test` 和 `cargo test --locked -p meow-api --test api_test`，预期有效配置通过且失败响应保留旧路由。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: report unavailable declared rule targets before apply"`，登记测试结果、提交 SHA 和下一项。

### C04 锁定托管配置来源

**Files** Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-config/src/safe_path.rs` · Modify `crates/meow-api/src/routes.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 引入 CLI --managed-desktop 以及 meow_config::enable_managed_desktop() / managed_desktop() -> bool，供同进程启动和 API 校验共享。

- [ ] 增加 `managed_core_accepts_host_payload_and_rejects_file_override`，按正常入口组织夹具。断言 `assert_eq!(inline_status, 204)`、`assert!(matches!(file_status, 400 | 403))`、`assert_eq!(served_body, b"INLINE")`、`assert_eq!(read_outside_home, 0)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control managed_core_accepts_host_payload_and_rejects_file_override -- --exact`。基线预期--managed-desktop 未识别或任意 path 可读。
- [ ] 对照 f3 启动参数，在可信宿主选择工作目录和内联配置时保留托管路径。拒绝托管调用的 PUT path 和空体文件重载，关闭 SKIP_SAFE_PATH_CHECK 的托管例外，用现有安全路径校验覆盖越界与符号链接。普通 -f 维持现有权限。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test offline_config_test` 与 `cargo test --locked -p meow-api --test api_test`，预期普通文件和受控内联继续工作。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: enforce managed core config source boundaries"`，登记测试结果、提交 SHA 和下一项。

### C05 PUT 原始 YAML 和 Base64 载荷

**Files** Modify `crates/meow-api/src/routes.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费现有 PutConfigsBody.payload 与 C04 授权规则，保留 JSON {payload: string}。

- [ ] 增加 `put_configs_accepts_yaml_and_base64`，按正常入口组织夹具。断言 `assert_eq!(raw_yaml_status, 204)`、`assert_eq!(base64_status, 204)`、`assert_eq!(fallback_reply, b"BASE64")`、`assert_eq!(invalid_status, 400)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control put_configs_accepts_yaml_and_base64 -- --exact`。基线预期原始 YAML 被 Base64 解码拒绝。
- [ ] 复用同一候选解析和替换事务，让 payload 接收有效 YAML 或已有标准 Base64 YAML。保持已支持的 path 优先顺序和权限。畸形载荷、已识别的密文及冲突场景验证现有失败语义。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-api --test api_test` 与 `cargo test --locked -p meow-app --test age_config_test`，预期管理 API 和 age 启动回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: accept raw yaml in controller config payloads"`，登记测试结果、提交 SHA 和下一项。

### C06 PUT 空对象重载启动文件

**Files** Modify `crates/meow-api/src/routes.rs` · Modify `crates/meow-app/src/main.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 AppState.config_path、现有不可写配置限制及 C04 权限。PUT /configs {} 仅使用获准的持久启动源。

- [ ] 增加 `empty_put_reloads_persisted_config_without_overwriting_age`，按正常入口组织夹具。断言 `assert_eq!(file_reload_status, 204)`、`assert_eq!(routed_reply, b"UPDATED")`、`assert!(managed_or_ephemeral_status >= 400)`、`assert_eq!(age_bytes_after, age_bytes_before)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control empty_put_reloads_persisted_config_without_overwriting_age -- --exact`。基线预期普通持久来源返回 400 或文件更新未生效。
- [ ] 复用普通文件加载和候选切换。受保护的 age 文件保持目前外部替换限制及字节不变，返回明确的受保护来源错误。--config-string 与托管实例无持久文件时明确拒绝。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test age_config_test`、`cargo test --locked -p meow-app --test offline_config_test` 与 `cargo test --locked -p meow-api --test api_test`，预期已有配置、密文和监听语义通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: reload authorized persisted config on empty put"`，登记测试结果、提交 SHA 和下一项。

### C07 原子热更 HTTP、SOCKS5、Mixed 监听

**Files** Modify `crates/meow-api/src/routes.rs` · Modify `crates/meow-api/src/tcp_listeners.rs` · Modify `crates/meow-app/src/main.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 update_configs 及 TcpListeners。对 PATCH /configs 的 port、socks-port、mixed-port、mode、tun.enable 保留字段级语义。

- [ ] 增加 `patch_tcp_ports_prebinds_and_rolls_back_on_conflict`，按正常入口组织夹具。断言 `assert_eq!(patch_status, 204)`、`assert_eq!(new_port_replies, [b"H", b"S", b"M"])`、`assert_eq!(conflict_status, 409)`、`assert_eq!(config_after_conflict, config_before_conflict)`、`assert_eq!(old_stream_reply, b"STILL-OPEN")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control patch_tcp_ports_prebinds_and_rolls_back_on_conflict -- --exact`。基线预期204 后新端口未监听或冲突时部分生效。
- [ ] 先验证重启字段和预绑定新增 TCP 监听，再整体切换。端口 0 关闭对应监听，已有连接完成。回归 allow-lan、非零冲突、一次请求同时变 mode/tun.enable 及明确拒绝 restart-only 字段。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 与 `cargo test --locked -p meow-api --test api_test`，预期端口、模式和 TUN 的现有用例通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: hot reload controller tcp listener ports atomically"`，登记测试结果、提交 SHA 和下一项。

### C08 限制托管 GeoData 资源路径

**Files** Modify `crates/meow-config/src/safe_path.rs` · Modify `crates/meow-config/src/geodata.rs` · Modify `crates/meow-app/src/main.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 C04 托管标志和 safe_path，GeoData 路径默认归属受信任工作目录。

- [ ] 增加 `managed_geodata_keeps_resources_in_owned_root`，按正常入口组织夹具。断言 `assert!(owned_relative_path_ok)`、`assert!(!escaped_path_ok && !symlink_path_ok)`、`assert_eq!(outside_bytes, original_outside_bytes)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control managed_geodata_keeps_resources_in_owned_root -- --exact`。基线预期GeoData 加载允许托管目录外路径。
- [ ] 复用现有 GeoData 搜索和文件许可，只接受受托管资源路径。对照 f3 补丁，宿主带绝对路径时仅允许规范化后仍在受信资源根内的路径。覆盖普通进程自定义路径与托管刷新前后。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib geodata` 和 `cargo test --locked -p meow-api --test api_test`，预期现有 GeoData 更新路径成功。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: keep managed geodata in approved resource paths"`，登记测试结果、提交 SHA 和下一项。

### C09 托管模式拒绝外部 SIP003 进程

**Files** Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-config/src/proxy_parser.rs` · Modify `crates/meow-app/src/main.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 C04 和 set_external_plugins_allowed，托管模式禁止启动外部插件，保留编译进内核的 SIP003 类型。

- [ ] 增加 `managed_external_plugin_cannot_spawn`，按正常入口组织夹具。断言 `assert!(failure_mentions_plugin_policy)`、`assert!(!helper_marker.exists())`、`assert!(builtin_plugin_config_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control managed_external_plugin_cannot_spawn -- --exact`。基线预期外部插件候选通过校验或启动了夹具。
- [ ] 复用现有 allow 检查，在探测可执行文件与建造 adapter 之前应用托管条件。普通模式支持当前插件选项和 --no-external-plugins。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib plugin`，预期编译开关和既有插件用例通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: prohibit external proxy plugins in managed core"`，登记测试结果、提交 SHA 和下一项。

### C10 托管健康检查信任系统登记的 CA

**Files** Modify `crates/meow-proxy/src/health.rs` · Modify `crates/meow-dns/src/client.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 probe_once 和 DNS tls_layer 的 TLS 建造器，对照 f3 在 Linux 读取测试来宾系统信任根。

- [ ] 增加 `managed_linux_health_and_dns_share_trust_without_bypass`，按正常入口组织夹具。断言 `assert!(trusted_https_probe_ok && trusted_dns_query_ok)`、`assert!(!untrusted_probe_ok && !untrusted_dns_query_ok)`、`assert_eq!(selected_group_member, "HEALTHY")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control managed_linux_health_and_dns_share_trust_without_bypass -- --ignored --exact`。基线预期装载了私有 CA 的隔离系统仍反馈探测失败。
- [ ] 共用现有 with_system_roots 路径并保持默认可信根。隔离来宾以测试根验证受保护的 HTTPS 端点、DNS TLS 和 URL-test 切换，同时验证未知根及证书主机名不匹配被拒绝。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 必须在隔离 Linux GNU 运行并登记两条实际 TLS 链的结果。
- [ ] 运行 `cargo test --locked -p meow-proxy --lib health` 和 `cargo test --locked -p meow-dns --lib`，预期既有信任及探测通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: apply system trust to managed health and dns"`，登记测试结果、提交 SHA 和下一项。

### C11 绑定 Windows 托管进程租约

**Files** Modify `crates/meow-app/src/main.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 C04 --managed-desktop、既有 ShutdownSignal 和 TUN 停止钩子。stdin 管道 EOF 结束托管进程，留有 CLI 原终止方式。

- [ ] 增加 `managed_windows_core_reaps_when_host_lease_closes`，按正常入口组织夹具。断言 `assert!(core_running_while_lease_open)`、`assert!(exit.success())`、`assert!(listeners_closed && route_dns_baseline_restored)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control managed_windows_core_reaps_when_host_lease_closes -- --ignored --exact`。基线预期宿主管道关闭后 Core 仍在或清理未完成。
- [ ] 把现有 f3 stdin 关闭语义接到统一异步关闭路径。Windows GNU 隔离来宾中保持租约、关闭租约、正常退出及运行中去掉默认路由各有独立超时断言。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 T02 完成后运行该任务。保存来宾网络前后快照。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload` 和托管启动、退出复测，预期嵌入与独立监听清理一致。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: shut down managed windows core on host lease loss"`，登记测试结果、提交 SHA 和下一项。

### C12 长驻托管进程和 TUI 退出回归

**Files** Modify `crates/meow-app/src/main.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-config/src/proxy_provider_refresh.rs` · Modify `crates/meow-config/src/rule_provider_refresh.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 C01–C11、T01/T02 的运行路径与真实 Clash of Rust TUI。观测 20 次循环的开放监听、TCP/UDP 连接、临时资源以及 PID。

- [ ] 增加 `managed_core_survives_reload_failures_and_tui_exit`，按正常入口组织夹具。断言 `assert_eq!(reload_cycles, 20)`、`assert_eq!(failed_refresh_reply, b"LAST-GOOD")`、`assert_eq!(controller_pid_after_tui, controller_pid_before_tui)`、`assert_eq!(active_stats_after_drain, (0, 0))`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control managed_core_survives_reload_failures_and_tui_exit -- --ignored --exact`。基线预期失败刷新改写选择、监听资源增长或退出破坏后台。
- [ ] 先跑故障注入，复用已有监听重载和 provider 刷新机制修复观察到的首个生命周期问题。如果基线已稳定，保留能失效验证的回归与复现文档，按验证型任务提交。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 需 Windows/Linux GNU 制品及 Clash of Rust 本地制品。连接和可绑定端口归零，句柄在同一平台同配置的基线波动内。
- [ ] 运行 `cargo test --locked -p meow-app --test listener_reload`、`cargo test --locked -p meow-app --test offline_config_test`，以及总计划中的客户端 rule provider 和 TUI 退出场景，预期原控制器可继续接受请求。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "test: cover managed core recovery and tui exit"`，登记测试结果、提交 SHA 和下一项。

### C13 启用控制器 DoH 路径

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-api/src/endpoint.rs` · Modify `crates/meow-api/src/routes.rs` · Modify `crates/meow-api/Cargo.toml` · Modify `crates/meow-app/Cargo.toml` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 v1.19.34 的 external-doh-server 路径、现有控制器监听和 D02 的 DNS 线路。设置 /dns-wire 时发布该路径。

- [ ] 增加 `controller_external_doh_forwards_dns_and_keeps_admin_auth`，按正常入口组织夹具。断言 `assert_eq!(unauthenticated_doh_status, 200)`、`assert_eq!(unauthenticated_admin_status, 401)`、`assert_eq!(content_type, "application/dns-message")`、`assert_eq!(response_addresses, ["192.0.2.42"])`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control controller_external_doh_forwards_dns_and_keeps_admin_auth -- --exact`。基线预期external-doh-server 未绑定路径或请求未进入 DNS。
- [ ] 按 Go `hub/route/server.go` 把显式启用的 DoH 路径挂到控制器鉴权组外，现有管理 API 继续要求 secret。GET 接收 dns=，POST 接收 wire 报文，测试错误 MIME、畸形请求和禁用后的 404。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-api --test api_test` 与 `cargo test --locked -p meow-api --test api_endpoint_test`，预期共享 TLS、旧 DNS JSON 和 /ui 通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: serve dns over https on the configured controller path"`，登记测试结果、提交 SHA 和下一项。

### C14 控制器客户端证书校验和原位换证

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-api/src/endpoint.rs` · Modify `crates/meow-api/src/routes.rs` · Modify `crates/meow-transport/src/tls/server.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费现有 API TLS 配置和 Go tls.client-auth-type / client-auth-cert。供 I18/I25 复用的 `TlsClientAuthPolicy` 包含 NoClientCert、RequestClientCert、RequireAnyClientCert、VerifyClientCertIfGiven、RequireAndVerifyClientCert，以及验证所需 CA PEM。轮换沿用 TLS 证书路径和配置应用事务。

- [ ] 增加 `controller_mtls_rotation_keeps_previous_valid_context`，按正常入口组织夹具。断言 `assert!(!missing_client_cert_ok && !untrusted_client_ok)`、`assert!(trusted_client_ok)`、`assert_ne!(rotated_server_fingerprint, prior_fingerprint)`、`assert_eq!(after_bad_reload_fingerprint, rotated_server_fingerprint)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control controller_mtls_rotation_keeps_previous_valid_context -- --exact`。基线预期不验证客户端证书或替换证书后仍返回旧指纹。
- [ ] 在 meow-transport 的 TLS server 中封装客户端验证策略，API acceptor 使用同一策略。在构造成功后原子发布快照，覆盖证书链、主机名校验与 Bearer secret 并存。证书错误返回应用失败，原监听和已建立会话继续工作。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-api --test api_endpoint_test` 与 `cargo test --locked -p meow-api --test api_test`，预期 HTTP/HTTPS、外部路由与 /ui 全部通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: authenticate controller tls clients and rotate certificates"`，登记测试结果、提交 SHA 和下一项。

### C15 控制器监听 socket mark

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-api/src/endpoint.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 Go external-controller-routing-mark: 42 及现有 socket2 监听入口。以 Linux SO_MARK 查询实际绑定 socket。

- [ ] 增加 `controller_linux_mark_applies_to_real_listener`，按正常入口组织夹具。断言 `assert_eq!(listener_mark, 42)`、`assert!(connected_with_mark)`、`assert_ne!(unprivileged_or_unsupported_status, "applied")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control controller_linux_mark_applies_to_real_listener -- --ignored --exact`。基线预期配置被忽略或内核套接字未见 mark。
- [ ] 在 bind 前设置配置的有效 mark，权限或 OS 不支持时给出明确失败。以 Linux netns 读取新监听标记，测试 TCP/TLS 与无标记默认部署。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 使用有 netns 和查询 socket 标记权限的隔离 Linux。
- [ ] 运行 `cargo test --locked -p meow-api --test api_endpoint_test`，预期现有未加标记监听通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: apply linux socket marks to controller listeners"`，登记测试结果、提交 SHA 和下一项。

### C16 在连接上暴露客户端实际使用的 providerChains

**Files** Modify `crates/meow-api/src/routes.rs` · Modify `crates/meow-common/src/adapter.rs` · Modify `crates/meow-tunnel/src/tunnel.rs` · Modify `crates/meow-tunnel/src/statistics.rs` · Modify `crates/meow-config/src/proxy_provider.rs` · Test `crates/meow-app/tests/f4_control.rs`

**Interfaces** 消费 proxy/group 运行时选择结果与 C01/C02。GET /connections 保留 chains 并按 Go 顺序填 providerChains；同一快照供 WebSocket 使用。

- [ ] 增加 `controller_provider_chains_attribute_nested_tcp_and_udp`，按正常入口组织夹具。断言 `assert_eq!(leaf_chain, ["LEAF", "INNER", "PICK"])`、`assert_eq!(provider_chains, ["FILES"])`、`assert!(direct_provider_chains.is_empty())`、`assert_eq!(client_displayed_provider, "FILES")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_control controller_provider_chains_attribute_nested_tcp_and_udp -- --exact`。基线预期通过嵌套 provider 的活跃连接缺字段或归因为外层组。
- [ ] 按真实选择结果传播 provider 名，不用静态名称逆推。覆盖 TCP、UDP、同名成员、刷新的既有连接和 DIRECT。使用现有 Clash of Rust 控制器模型验证读取到的 provider 值。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-api --test api_test`、`cargo test --locked -p meow-listener --test socks5_udp_user` 及总计划的客户端连接读取用例，预期现有连接计数与解析通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: report provider chains on controller connections"`，登记测试结果、提交 SHA 和下一项。
