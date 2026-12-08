# f4 DNS、嗅探与资源 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task in the current session. Steps use checkbox syntax for tracking.

**Goal** 修复真实 DNS、嗅探和资源更新路径，覆盖 Mihomo 配置语义以及候选生效失败的恢复。

**Architecture** DNS 监听、路由解析与控制器共用 resolver 策略。GeoData 和 provider 资源沿用解析、验证、原子应用的边界。用临时环回 DNS、HTTP 和 TCP/UDP 服务观察网络结果。

**Tech Stack** Hickory、Tokio、Serde、现有 DNS cache、规则引擎、HTTP 下载和配置热更。

**Spec** [meow-rs 0.30.0-f4 代理服务基座设计](../specs/2026-12-07-meow-f4-proxy-service-design.md)

## Global Constraints

- 工作分支 `0.30.0-f4` 起自 `898daaf6126e31b19cfba7e63245291870e5c2b3`。保持官方 `0.30.0`，发行任务将维护号由 `3` 改为 `4`。
- 对照 Mihomo `v1.19.34` 的 `0455d0d28c4526937380505153e65a843d8612e8`。用临时目录及环回对端执行诊断与互通用例，密钥与公开节点凭据留在工作树之外。
- Windows x64 GNU 与 Linux x64 GNU 均用 Rust 1.100.1。系统代理、TUN、路由和 DNS 改动在隔离来宾执行。原生、模拟、交叉构建各自留证。
- 改动范围为 meow-rs。保留默认 `/ui` 和 `external-ui`。Clash of Rust 的 GUI、TUI 和 CLI 使用现有入口与本地制品验收，保留其已有编辑。
- 一次一项。目标测试、受影响回归、评审和独立本地提交均通过后，登记完整 SHA 并开始下一项。门槛失败就在本项排查。macOS 在其余功能之后按已批准的延期安排验收。
- [总计划](2026-12-07-meow-f4-implementation.md)规定跨文档顺序、系统环境、证据格式与提交检查。

## Review Focus

- D01/D02 A 与 AAAA 使用相同过滤顺序，DNS 无记录、NXDOMAIN 和超时结果可以区分。
- D03/D04 目标端口相同但协议不同的嗅探行为保持隔离，`false` 的局部覆盖有优先级。
- D05/D06 字面 IP 上游在标签路由下有明确解析路径，惰性 fallback 无查询泄漏。
- D07–D14 在容量淘汰、受限 socket、DHCP 续约、H3/SNI 冲突及坏 geosite 下逐一验证。
- D15–D19 损坏 GeoData、超限流、304 和错误 bundle 路径均保留上一次有效结果。

---

## 文件职责

- `crates/meow-config/src/{raw,dns_parser,lib}.rs` 接收 DNS 和嗅探字段，组装运行配置。
- `crates/meow-dns/src/{resolver,cache,fakeip,server,upstream,client}.rs` DNS 分支选择、报文、缓存和传输。
- `crates/meow-listener/src/sniffer.rs` TCP、QUIC 嗅探元数据与优先级。
- `crates/meow-{config,rules}/src` 复用 GeoData 文件选择及规则 matcher。
- `crates/meow-config/src/{rule_provider,proxy_provider,internal_http}.rs` 资源读取、缓存键、下载限制。
- `crates/meow-app/tests/f4_dns_resources.rs` 临时 Go 对照输入与 meow 实际网络回显夹具。

## 实施任务

### D01 Fake-IP 有序规则模式

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/dns_parser.rs` · Modify `crates/meow-dns/src/fakeip.rs` · Modify `crates/meow-dns/src/resolver.rs` · Create/Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 RawDns.fake_ip_filter_mode 和现有规则解析。dns.fake-ip-filter-mode: rule 接收 DOMAIN,real.example.test,real-ip 后接 MATCH,fake-ip。

- [ ] 增加 `fake_ip_rules_choose_real_or_fake_in_order_for_both_families`，按正常入口组织夹具。断言 `assert_eq!((a, aaaa), (real_v4, real_v6))`、`assert!(fake_v4_pool.contains(&other_a) && fake_v6_pool.contains(&other_aaaa))`、`assert!(!unknown_filter_mode_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources fake_ip_rules_choose_real_or_fake_in_order_for_both_families -- --exact`。基线预期rule 被降级为 blacklist 或首次匹配顺序错误。
- [ ] 构造保持声明顺序的过滤器，限用于支持的域规则和规则集。对反转列表、未知操作、whitelist/blacklist 以及 A/AAAA 流量进行校验。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-dns --lib` 与 `cargo test --locked -p meow-config --lib`，预期原两种过滤模式通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: match fake ip rules in declaration order"`，登记测试结果、提交 SHA 和下一项。

### D02 DNS 查询返回真实响应报文

**Files** Modify `crates/meow-api/src/routes.rs` · Modify `crates/meow-dns/src/resolver.rs` · Modify `crates/meow-dns/src/upstream.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 Resolver::forward_generic(&self, domain: &str, query_name: &Name, record_type: RecordType) -> Option<Message>。GET /dns/query 按旧键输出 Status、Question、Answer、Authority、Additional。

- [ ] 增加 `dns_query_reports_wire_rcode_ttl_and_sections_for_address_records`，按正常入口组织夹具。断言 `assert_eq!((ok["Status"], ok["Answer"][0]["TTL"]), (json!(0), json!(37)))`、`assert_eq!(nxdomain["Status"], 3)`、`assert!(!nxdomain["Authority"].as_array().unwrap().is_empty())`、`assert_eq!((aaaa["Answer"][0]["type"], timed_out_status), (json!(28), 500))`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources dns_query_reports_wire_rcode_ttl_and_sections_for_address_records -- --exact`。基线预期固定 TTL=60 或 NXDOMAIN 变成 NOERROR。
- [ ] 把 A/AAAA 接到保有报文的解析通路，保留当前 nameserver-policy、地址 fallback、Hosts、Fake-IP 和 IPv6 过滤语义。保留 POST 简化接口。用 CNAME、SOA、附加记录、NODATA、NXDOMAIN 和超时的本地应答覆盖。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-dns --lib` 和 `cargo test --locked -p meow-api --test api_test`，预期现有客户端响应字段与解析通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: report actual dns response metadata through controller"`，登记测试结果、提交 SHA 和下一项。

### D03 嗅探按源和目的地址排除

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-listener/src/sniffer.rs` · Modify `crates/meow-listener/src/tun/udp.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 parse_sniffer_config 和 SnifferRuntime::wants_quic()/sniff()/sniff_bytes() 的 Metadata。skip-src-address / skip-dst-address 接受 CIDR 和 Go 支持的 rule-set 引用。

- [ ] 增加 `sniffer_skips_addresses_before_tcp_and_quic_classification`，按正常入口组织夹具。断言 `assert_eq!(excluded_route, "ORIGINAL")`、`assert_eq!(included_route, "SNI")`、`assert!(excluded_metadata.sniff_host.is_none())`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources sniffer_skips_addresses_before_tcp_and_quic_classification -- --exact`。基线预期源或目的 CIDR 匹配后仍嗅探并改变规则结果。
- [ ] 在解码前复用同一个地址过滤判定。源和目的各以 IPv4、IPv6 与刷新后的规则集验证，包含连接不带来源元数据的路径。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib` 与 `cargo test --locked -p meow-listener --lib sniffer`，预期旧端口筛选及默认功能通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: exclude source and destination addresses from sniffing"`，登记测试结果、提交 SHA 和下一项。

### D04 每协议嗅探覆盖目的地

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/lib.rs` · Modify `crates/meow-listener/src/sniffer.rs` · Modify `crates/meow-listener/src/tun/udp.rs` · Modify `crates/meow-tunnel/src/sniff.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 D03 过滤后的 HTTP/TLS/QUIC 结果；sniffer.sniff.<PROTOCOL>.override-destination 的显式布尔值优先于总开关。

- [ ] 增加 `sniffer_protocol_override_preserves_original_when_disabled`，按正常入口组织夹具。断言 `assert_eq!(tls_metadata.destination, original_ip)`、`assert_eq!(tls_metadata.sniff_host.as_deref(), Some("sni.example.test"))`、`assert_eq!(http_dial_destination, "host.example.test")`、`assert_eq!(quic_dial_destination, expected_quic_destination)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources sniffer_protocol_override_preserves_original_when_disabled -- --exact`。基线预期TLS 局部 false 被顶层 true 覆盖或 QUIC 使用全局值。
- [ ] 应用协议选择后的覆盖设置，区分已识别域名、匹配规则地址及真实拨号目标。覆盖全局 false + 局部 true，局部缺省，嗅探失败及规则显式选路。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib` 与 `cargo test --locked -p meow-listener --lib sniffer`，预期旧默认行为通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: honor per protocol sniff destination overrides"`，登记测试结果、提交 SHA 和下一项。

### D05 避免托管 DNS 节点解析环

**Files** Modify `crates/meow-config/src/dns_parser.rs` · Modify `crates/meow-dns/src/respect_rules.rs` · Modify `crates/meow-dns/src/client.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 C04 托管启动和 validate_node_policy_proxy_tags，识别真实 DIRECT 类型与字面 IP 上游。

- [ ] 增加 `node_dns_direct_tag_rejects_hostname_reentry_and_uses_literal`，按正常入口组织夹具。断言 `assert!(error.contains("literal") && error.contains("NODE"))`、`assert_eq!(upstream_requests, 1)`、`assert_eq!(resolved_ip, "192.0.2.42")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources node_dns_direct_tag_rejects_hostname_reentry_and_uses_literal -- --exact`。基线预期带 DIRECT adapter 标签的上游域名未在预检拒绝或启动后递归。
- [ ] 按 f3 补丁保留 DIRECT tag 的 interface-name 与 routing-mark。阻止需通过节点自身回查的名称上游，用环回 DNS 记录发起的查询次数和重复重载后的绑定。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-dns --lib`、`cargo test --locked -p meow-config --lib` 和 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test direct_dns`，预期加密 DNS 和显式标签回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: prevent direct-tagged node resolver reentry"`，登记测试结果、提交 SHA 和下一项。

### D06 惰性查询 fallback 解析器

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/dns_parser.rs` · Modify `crates/meow-dns/src/resolver.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 dns.fallback-lazy-query，默认保持现有主/备用策略；true 启用延迟发起。

- [ ] 增加 `dns_fallback_lazy_query_starts_only_after_primary_needs_it`，按正常入口组织夹具。断言 `assert_eq!(fallback_queries_for_allowed, 0)`、`assert_eq!(fallback_queries_for_filtered, 1)`、`assert_eq!(filtered_answer, "192.0.2.42")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources dns_fallback_lazy_query_starts_only_after_primary_needs_it -- --exact`。基线预期主解析成功时也向 fallback 发送查询。
- [ ] 在当前 fallback 策略分支决定何时发起查询。通过查询计数测试允许、被过滤、主超时和命中域名筛选，保持 D02 响应元数据。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-dns --lib` 与 `cargo test --locked -p meow-config --lib`，预期非惰性 fallback 和 policy 通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: query fallback dns lazily when configured"`，登记测试结果、提交 SHA 和下一项。

### D07 可配置 DNS 缓存算法和容量

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/dns_parser.rs` · Modify `crates/meow-dns/src/cache.rs` · Modify `crates/meow-dns/src/resolver.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 dns.cache-algorithm: lru|arc 与 dns.cache-max-size: 2，缺省使用当前行为。

- [ ] 增加 `dns_cache_bounds_lru_and_arc_under_recurring_reads`，按正常入口组织夹具。断言 `assert_eq!(lru_a_upstream_queries, 2)`、`assert_eq!(arc_hot_set_upstream_queries, 1)`、`assert!(cache_entries <= 2)`、`assert!(!unknown_cache_algorithm_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources dns_cache_bounds_lru_and_arc_under_recurring_reads -- --exact`。基线预期cache-max-size=2 被忽略或 ARC 热点行为仍等同 LRU。
- [ ] 保留统一缓存接口，LRU 继续使用现有实现。ARC 采用适配性淘汰，用三键预热、两键并发和热点重复序列固定容量及淘汰结果，覆盖负缓存 TTL 和失效刷新。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-dns --lib` 与 `cargo test --locked -p meow-config --lib`，预期现有缓存一致性和 TTL 回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: configure dns cache replacement and capacity"`，登记测试结果、提交 SHA 和下一项。

### D08 DNS Fake-IP 答复 TTL

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/dns_parser.rs` · Modify `crates/meow-dns/src/fakeip.rs` · Modify `crates/meow-dns/src/resolver.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 dns.fake-ip-ttl: 23 和 D01 fake/real 结果，D02 JSON 与 UDP DNS 观察同一 TTL。

- [ ] 增加 `fake_ip_ttl_changes_only_synthesized_answers`，按正常入口组织夹具。断言 `assert_eq!((fake_a_ttl, fake_aaaa_ttl, real_ttl), (23, 23, 37))`、`assert!(!negative_fake_ip_ttl_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources fake_ip_ttl_changes_only_synthesized_answers -- --exact`。基线预期配置 23 秒后合成答案仍用固定 TTL。
- [ ] 在构造 fake A/AAAA 应答时使用已验证 TTL，保留无配置默认值，并确认该 TTL 对映射生命周期与磁盘恢复的实际契约。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-dns --lib` 与 `cargo test --locked -p meow-config --lib`，预期 Fake-IP 保存及回读通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: honor configured fake ip answer ttl"`，登记测试结果、提交 SHA 和下一项。

### D09 单独启用 DNS IPv6

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/dns_parser.rs` · Modify `crates/meow-dns/src/resolver.rs` · Modify `crates/meow-app/src/main.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费独立 dns.ipv6 和 app 顶层 ipv6，在 DNS 查询对照四种组合。

- [ ] 增加 `dns_ipv6_policy_is_independent_of_application_ipv6`，按正常入口组织夹具。断言 `assert_eq!(aaaa_with_dns_ipv6_true, Some("2001:db8::42"))`、`assert_eq!(aaaa_with_dns_ipv6_false, None)`、`assert_eq!(a_after_toggling, Some("192.0.2.42"))`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources dns_ipv6_policy_is_independent_of_application_ipv6 -- --exact`。基线预期DNS AAAA 取决于顶层 ipv6 或始终同一结果。
- [ ] 保留 app 监听、拨号的 IPv6 设置。用独立的 resolver 策略决定 AAAA、IPv6 Fake-IP 和 node bootstrap 支持，未设置 dns.ipv6 时保持 Go 和既有配置兼容。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-dns --lib`、`cargo test --locked -p meow-config --lib` 和 `cargo test --locked -p meow-app --test offline_config_test`，预期 bootstrap 与双栈回归通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: honor dns ipv6 independently of listener address policy"`，登记测试结果、提交 SHA 和下一项。

### D10 DNS 双栈查询 IPv6 等待预算

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/dns_parser.rs` · Modify `crates/meow-dns/src/client.rs` · Modify `crates/meow-dns/src/resolver.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 Mihomo dns.ipv6-timeout，单位毫秒，控制双栈地址解析等待 AAAA 的预算。用 20 和 500 对照默认 100。D02 的 AAAA 查询沿用单类型传输超时。

- [ ] 增加 `dns_ipv6_timeout_bounds_dual_stack_lookup`。夹具立即回复 A，把 AAAA 延后 200 ms。断言 `assert_eq!(dialed_ip_with_20_ms_budget, "192.0.2.42")`、`assert_eq!(dialed_ip_with_500_ms_budget, "2001:db8::42")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources dns_ipv6_timeout_bounds_dual_stack_lookup -- --exact`。基线预期缩短 AAAA 等待的配置被忽略，或仍使用既有 IPv6 等待值。
- [ ] 在 resolver 双栈合并处应用预算，保留 per-upstream 超时。用立即应答的 A，与经夹具控制的快、慢、无应答 AAAA 检查预算和取消。验证零值依 Go 行为、负值无法加载和默认行为。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-dns --lib` 和 `cargo test --locked -p meow-config --lib`，预期超时重试及取消不遗留任务。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: configure dns ipv6 wait budget"`，登记测试结果、提交 SHA 和下一项。

### D11 DNS 监听 socket mark

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/dns_parser.rs` · Modify `crates/meow-dns/src/server.rs` · Modify `crates/meow-app/src/main.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 dns.listen-routing-mark: 42，按平台传入 UdpSocket/TcpListener 初始化。

- [ ] 增加 `dns_mark_is_applied_to_udp_and_tcp_listeners`，按正常入口组织夹具。断言 `assert_eq!((udp_mark, tcp_mark), (42, 42))`、`assert_eq!(bound_reply, "192.0.2.42")`、`assert!(!missing_capability_reports_success)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources dns_mark_is_applied_to_udp_and_tcp_listeners -- --ignored --exact`。基线预期dns.listen-routing-mark 未设置 SO_MARK。
- [ ] 在两种 socket 绑定前使用现有 Linux mark helper，权限错误可观察。支持 mark=0 的当前行为及非 Linux 明确拒绝。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。在隔离 Linux netns 读取实际 socket mark。
- [ ] 运行 `cargo test --locked -p meow-dns --lib` 与 `cargo test --locked -p meow-config --lib`，预期默认监听和 TCP DNS 均通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: mark linux dns listener sockets"`，登记测试结果、提交 SHA 和下一项。

### D12 指定接口的 DHCP 上游 DNS

**Files** Modify `crates/meow-config/src/dns_parser.rs` · Modify `crates/meow-dns/src/upstream.rs` · Modify `crates/meow-dns/src/client.rs` · Modify `crates/meow-dns/src/system.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 nameserver: [dhcp://eth-f4] 与现有 dhcp://system。对照 Mihomo 在受支持平台用指定接口获取 DHCP DNS。

- [ ] 增加 `dns_dhcp_uses_selected_interface_and_refreshes_lease`，按正常入口组织夹具。断言 `assert_eq!(first_nameserver, old_lease_ip)`、`assert_eq!(renewed_nameserver, new_lease_ip)`、`assert!(!missing_interface_query_succeeded)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources dns_dhcp_uses_selected_interface_and_refreshes_lease -- --ignored --exact`。基线预期dhcp://eth-f4 不通过解析或回退到系统任意接口。
- [ ] 建立接口级 lease 状态，覆盖续约与接口消失；禁止静默回退到另一接口。用隔离网络提供受控 DHCP 响应，记录每个支持平台和显式不可用的平台。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。 隔离 Linux veth/网络命名空间内运行；每个额外声明支持的平台重复原生用例。
- [ ] 运行 `cargo test --locked -p meow-dns --lib` 和 `cargo test --locked -p meow-config --lib`，预期 system/dhcp://system 和 nameserver-policy 路径原样通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: resolve dns upstream from a selected dhcp interface"`，登记测试结果、提交 SHA 和下一项。

### D13 兼容 Mihomo DoH fragment 和 SNI

**Files** Modify `crates/meow-config/src/dns_parser.rs` · Modify `crates/meow-dns/src/upstream.rs` · Modify `crates/meow-dns/src/client.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费现有 NameServerUrl 及 H3Policy；保留 ?h3=prefer|true|false、#SNI，同时解释 Go #h3=true 和组合参数。

- [ ] 增加 `doh_h3_fragment_and_query_preserve_sni_and_upstream_path`，按正常入口组织夹具。断言 `assert_eq!(wire_alpn, "h3")`、`assert_eq!(tls_sni, "dns.example.test")`、`assert_eq!(request_uri, "/dns-query?token=fixture")`、`assert!(!invalid_h3_value_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources doh_h3_fragment_and_query_preserve_sni_and_upstream_path -- --exact`。基线预期#h3=true 被当作证书名或 H3 未启用。
- [ ] 按现有 ?h3 显式值、Go fragment、prefer-h3 的顺序选 H3，保留 SNI 选择与证书验证、原查询参数和 ?proxy 标签。以本地 H2/H3 服务器验证冲突和缺省。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-dns --lib` 与 `cargo test --locked -p meow-config --lib`，预期现有 URI、代理标记和 H2 回退用例通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "fix: support mihomo doh fragment options without losing sni"`，登记测试结果、提交 SHA 和下一项。

### D14 DNS fallback 按 geosite 选择

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/dns_parser.rs` · Modify `crates/meow-dns/src/resolver.rs` · Modify `crates/meow-rules/src/geosite.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 dns.fallback-filter.geosite 与当前 GEOSITE matcher，在 D06 请求分派前应用。

- [ ] 增加 `dns_fallback_filter_geosite_uses_current_ruleset`，按正常入口组织夹具。断言 `assert_eq!(listed_domain_result, fallback_ip)`、`assert_eq!(unlisted_domain_result, primary_ip)`、`assert!(invalid_geosite_config_rejected)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources dns_fallback_filter_geosite_uses_current_ruleset -- --exact`。基线预期fallback-filter.geosite 被忽略或列表域名仍走主上游。
- [ ] 复用 GeoSite 数据加载和 matcher，区分域名门控与 IP 结果过滤。用小型 DAT 与热更新验证列表变化、未知标签和未配置默认。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-dns --lib`、`cargo test --locked -p meow-config --lib` 与 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test geodata`，预期 GeoData 热更新和原 fallback 通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: route dns fallback using geosite filters"`，登记测试结果、提交 SHA 和下一项。

### D15 加载 GeoIP.dat 供解析与路由

**Files** Modify `crates/meow-config/src/geodata.rs` · Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-rules/src/geoip.rs` · Modify `crates/meow-app/src/geodata_fetch.rs` · Modify `crates/meow-api/src/routes.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 geodata-mode: true 与 geox-url.geoip。供 GEOIP/SRC-GEOIP/DNS 地区筛选使用现有读接口。

- [ ] 增加 `geoip_dat_routes_ipv4_and_ipv6_and_preserves_good_reload`，按正常入口组织夹具。断言 `assert_eq!(geoip_rule_result, "DAT-HIT")`、`assert_eq!(src_geoip_rule_result, "DAT-HIT")`、`assert_eq!(bad_geo_update_reply, "DAT-HIT")`、`assert_eq!(mmdb_reply, "MMDB-HIT")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources geoip_dat_routes_ipv4_and_ipv6_and_preserves_good_reload -- --exact`。基线预期geodata-mode: true 被忽略或 DAT 不生效。
- [ ] 共用现有 GeoData 资源加载、解析、替换路径，新增 protobuf DAT 读取和范围校验。对 fixture 的 IPv4、IPv6、反向地区及损坏下载提供断言，保留 MMDB 默认。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test geodata`、`cargo test --locked -p meow-config --lib` 和 `cargo test --locked -p meow-api --test api_test`，预期 POST /configs/geo、GeoSite 与 MMDB 热更通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: load geoip dat as a selectable geodata backend"`，登记测试结果、提交 SHA 和下一项。

### D16 GeoData loader 和 matcher 选择器

**Files** Modify `crates/meow-config/src/geodata.rs` · Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-rules/src/geosite.rs` · Modify `crates/meow-rules/src/geosite_dat.rs` · Modify `crates/meow-rules/src/geoip.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 Go geodata-loader: standard|memconservative、geosite-matcher: mph|succinct 及当前 legacy geoip-matcher 拼写的兼容规则。

- [ ] 增加 `geodata_selectors_choose_supported_loader_and_matcher`，按正常入口组织夹具。断言 `assert_eq!(standard_matches, memconservative_matches)`、`assert_eq!(mph_matches, succinct_matches)`、`assert!(!unknown_selector_ok)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources geodata_selectors_choose_supported_loader_and_matcher -- --exact`。基线预期已选模式只警告且不切换实际实现。
- [ ] 为选择器绑定明确的数据读取和匹配实现，复用现有 trie 与缓存；由可观察的分配/索引构建与分组匹配夹具确认实现选择，用带重复与否定条目的数据比对路由集合。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib`、`cargo test --locked -p meow-rules --lib` 与 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test geodata`，预期两种后端及旧配置通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: select geodata loader and domain matcher"`，登记测试结果、提交 SHA 和下一项。

### D17 限制 provider 下载大小

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/internal_http.rs` · Modify `crates/meow-config/src/proxy_provider.rs` · Modify `crates/meow-config/src/rule_provider.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 rule-providers 与 proxy-providers 的 size-limit: 1024，应用到实际读取阶段。

- [ ] 增加 `provider_size_limit_stops_stream_and_keeps_cache`，按正常入口组织夹具。断言 `assert_eq!(overlimit_reported_bytes, 1025)`、`assert_eq!(published_generation, previous_generation)`、`assert_eq!(cache_bytes, previous_cache_bytes)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources provider_size_limit_stops_stream_and_keeps_cache -- --exact`。基线预期size-limit: 1024 不阻止超限响应或覆盖既有缓存。
- [ ] 对 Content-Length 和分块读取分别限制。将 1024 字节、1025 字节、压缩展开超限、失败刷新与未限制的现有样本分开测试。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test offline_config_test`、`cargo test --locked -p meow-config --lib` 与 `cargo test --locked -p meow-api --test api_test`，预期正常下载、认证和 age 保存验证通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: enforce proxy and rule provider download limits"`，登记测试结果、提交 SHA 和下一项。

### D18 provider ETag 条件下载

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/internal_http.rs` · Modify `crates/meow-config/src/proxy_provider.rs` · Modify `crates/meow-config/src/rule_provider.rs` · Modify `crates/meow-config/src/proxy_provider_refresh.rs` · Modify `crates/meow-config/src/rule_provider_refresh.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 Go etag-support 全局开关及每个下载资源的 HTTP ETag，含 D17 限制。

- [ ] 增加 `provider_etag_revalidation_reuses_last_good_generation`，按正常入口组织夹具。断言 `assert_eq!(revalidation_header, Some("\"fixture-1\""))`、`assert_eq!(generation_on_304, last_good_generation)`、`assert!(new_etag_applied_only_after_valid_body)`、`assert_eq!(disabled_request_header, None)`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources provider_etag_revalidation_reuses_last_good_generation -- --exact`。基线预期第二次请求缺 If-None-Match 或 304 被当失败/空数据。
- [ ] 仅在有效内容应用后提交 ETag。304 复用已有对象，首次 304 无缓存给出失败。配置禁用及运行重载继续保留预期鉴权和来源边界。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-app --test offline_config_test`、`cargo test --locked -p meow-config --lib` 与 `cargo test --locked -p meow-api --test api_test`，预期已有下载、临时缓存与代理刷新通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: revalidate provider resources with etags"`，登记测试结果、提交 SHA 和下一项。

### D19 从规则 bundle 加载 path-in-bundle

**Files** Modify `crates/meow-config/src/raw.rs` · Modify `crates/meow-config/src/rule_provider.rs` · Modify `crates/meow-config/src/lib.rs` · Test `crates/meow-app/tests/f4_dns_resources.rs`

**Interfaces** 消费 v1.19.34 rule bundle 与 rule-providers.<name>.path-in-bundle、payload、path/url 的已验证优先级。

- [ ] 增加 `rule_provider_bundle_resolves_member_and_rejects_escape`，按正常入口组织夹具。断言 `assert_eq!(bundled_route, "BUNDLE-HIT")`、`assert_eq!(invalid_bundle_path_status, 400)`、`assert_eq!(reply_after_corrupt_bundle, "BUNDLE-HIT")`。
- [ ] 运行 `cargo test --locked -p meow-app --test f4_dns_resources rule_provider_bundle_resolves_member_and_rejects_escape -- --exact`。基线预期Go 同一 bundle 的规则成员缺失或未进入实际匹配。
- [ ] 从 Go 生成最小 bundle，沿用其成员路径格式和有界读取。把已校验成员交给现有 domain、ipcidr、classical parser，拒绝父目录、绝对路径和重复成员。临时 bundle 事务失败保持当前规则。
- [ ] 重跑同一命令。预期 `1 passed; 0 failed`。
- [ ] 运行 `cargo test --locked -p meow-config --lib`、`cargo test --locked -p meow-app --test offline_config_test` 与 `cargo test --locked --manifest-path integrations/flclash/Cargo.toml --test geodata`，预期 file/http/inline 更新与地理数据更新通过。审查相关边界并执行总计划的提交检查。
- [ ] 只暂存上列文件的本项改动，运行 `git commit -m "feat: load rule provider members from mihomo bundles"`，登记测试结果、提交 SHA 和下一项。
