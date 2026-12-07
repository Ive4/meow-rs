# meow-rs 0.30.0-f4 代理服务基座设计

用户已选定清单 1–22 项及各自子项。默认保留内置面板。实施顺序、测试门槛和提交边界见 [总实施计划](../plans/2026-12-07-meow-f4-implementation.md)。

## 目标

meow-rs 负责代理进程的运行、配置校验和应用、策略选择、DNS、流量转发、TUN 和供客户端使用的控制接口。默认构建继续提供内置网页面板 `/ui`，支持指定 `external-ui` 目录。Clash of Rust 通过同一控制接口提供桌面界面、TUI、订阅编辑及操作反馈。

需求清单覆盖之前实测的配置和控制接口差异，以及由源码确认的平台、协议和构建缺口。网页面板沿用当前默认行为，作为控制器回归场景。

## 基线和约束

- `0.30.0-f4` 分支起自 `898daaf6126e31b19cfba7e63245291870e5c2b3`，当前对应 Fork 版本 `0.30.0-f3`。官方工作区及依赖基线为 `0.30.0`。版本验收时只递增 [维护号](../../../crates/meow-common/fork-revision.txt)。
- 对照 Mihomo 官方 `v1.19.34`，提交 `0455d0d28c4526937380505153e65a843d8612e8`。缺口按代码入口、本地构建特性、实际协议或系统行为分别记录。
- Clash of Rust 主仓检查点为 `d4e377f7`。其 f3 集成工作树当前锁定 `898daaf6`，还带有 `resources/meow-desktop.patch`。使用它的控制器请求和集成用例作为参考，保留该工作树已有编辑。集成验收使用独立目录和可回退的本地制品选择。
- 构建和验证采用 Rust 1.100.1。f4 发布门槛为 Windows x64 GNU 和 Linux x64 GNU 运行测试。Linux 可以使用隔离 WSL，Windows 使用隔离来宾。涉及系统代理、路由和 DNS 的测试在隔离环境执行。其它架构有结果时分别记录原生、模拟器或交叉构建证据。
- 每项完成目标测试、受影响回归和评审后独立本地提交。任务记录包含命令、结果、Git SHA 和下一项。当前项的门槛未通过时留在该项排查。Mac 实机条件未就绪时，延续已经确认的 macOS 专项验收延期安排。

## 可单独选择的需求

编号对应用户已确认的范围和验收依据。实施顺序按依赖安排。

| 编号 | 需求 | 当前影响与验收边界 |
| --- | --- | --- |
| 1 | 策略组 `include-all` | 实测仅有静态节点的策略组从 `/proxies` 消失。对照 Mihomo 的静态节点与 provider 成员合并规则，以查询和实际分流验收，覆盖过滤、重名和刷新。 |
| 2 | 内联代理 provider | 实测 `proxy-providers.type: inline` 配置通过 `-t`，provider 被跳过，依赖它的组无法建立。验证加载、筛选、拨号和错误候选回滚。 |
| 3 | `PUT /configs` 输入兼容 | 实测 Mihomo 的原始 YAML 和空请求重载在 meow-rs 返回 400。增加等价入口，保留 Clash of Rust 已使用的 Base64 输入。有持久配置来源时才执行空请求重载，继承当前模式的文件访问限制。 |
| 4 | `PATCH /configs` 端口热更 | 实测修改 `mixed-port` 返回 204，端口未变。覆盖 HTTP、SOCKS5 和 Mixed 监听，验证端口占用回滚，以及 `mode`、`tun.enable` 的既有调用。显式变更需重启的字段时拒绝整份更新并说明原因。 |
| 5 | 托管进程的配置来源限制 | 从 Clash of Rust f3 补丁中提取已核实的通用配置来源契约。验证允许的内联变更、生效结果和不允许的文件访问，失败时原配置继续服务。 |
| 6 | Fake-IP 规则模式 | 实测 `fake-ip-filter-mode: rule` 降级为 `blacklist`。对照 Mihomo 验证规则顺序、真实 IP、Fake-IP、A/AAAA 和重载。 |
| 7 | DNS 查询结果保真 | Clash of Rust 会调用 `/dns/query`。让 A/AAAA 查询返回真实 RCODE、TTL 和响应段。使用可控解析端验证成功、NXDOMAIN 和解析失败的输出。 |
| 8 | 嗅探地址排除 | 实测 `skip-src-address` 和 `skip-dst-address` 被告警后忽略。分别验证排除与命中时的连接元数据和下游选择。 |
| 9 | 嗅探按协议覆盖 | 实测协议级 `override-destination` 被告警后忽略。验证局部设置的优先级，以及原域名、嗅探域名和实际目的地址。 |
| 10 | 托管 Linux TUN 的 DNS 恢复 | 复现下游补丁覆盖的分链路 DNS 行为。分别验证启动、应用失败和正常退出后的恢复。 |
| 11 | 配置预检与失败诊断 | 补齐常用配置引用丢失时的诊断。遇到声明过但未成功加载的 provider 或策略组时，预检和热更能给出定位信息，验证失败后保持原运行结果。可复用第 1、2 项的迁移样例。 |
| 12 | 长期运行与后台恢复 | 验证反复重载、provider 刷新失败、TUI 退出后后台常驻。观察进程、监听、路由、配置、缓存和资源是否恢复。 |

第 3 项在普通服务模式和托管模式分别验收。若同时选择第 5 项，先验证托管模式的配置来源限制，再扩展请求输入。

## 可按具体功能选择的扩展

同一行内的功能可以单独选择和交付。协议项需要配置、成功转发和失败场景的有效对端，TUN 项需要对应平台的系统网络证据。

| 编号 | 范围 | 子项 |
| --- | --- | --- |
| 13 | 托管 Core 补丁 | GeoData 路径权限、外部插件权限、宿主退出清理、DNS 节点解析、受保护测速。逐项确认当前 Core 与下游补丁的差异。 |
| 14 | DNS 配置差异 | `fallback-lazy-query`、缓存算法和容量、Fake-IP TTL、独立 IPv6 与超时、监听 socket 标记、按接口 DHCP、DoH 参数以及 `fallback-filter.geosite`。 |
| 15 | GeoData 与 provider 资源 | `GeoIP.dat` 后端、匹配器、provider 下载限制、ETag 和 `path-in-bundle`。已实现的 GeoData 热更新用于回归。 |
| 16 | 高级 TUN 和透明代理 | 分平台处理 `strict-route`、Linux `auto-redirect`、规则集路由、接口与 UID/端口过滤、默认网卡变化及指定目标的 DNS 劫持。验证各栈实际数据路径和配置映射。 |
| 17 | 现有出站子能力 | WireGuard 多 peer、AmneziaWG 与专用 DNS；VLESS XHTTP 的 `stream-up`、`packet-up` 和 H3；VMess 的 HTTP/H2/gRPC 与 Trojan gRPC；Hysteria v1 `faketcp`、Hysteria2 Realm；TUIC `udp-over-stream`、Mieru `traffic-pattern`、Snell v1/v2、MASQUE H2 与 `h3-l4proxy`。 |
| 18 | 新出站 | `shadowquic`、`gost-relay`、`sudoku`、`openvpn`、`tailscale`、`zerotier`、`easytier`。 |
| 19 | 新入站 | `tunnel`、Snell、VMess、Trojan、Hysteria2、Hysteria2 Realm、TUIC、ShadowQUIC、Mieru、Sudoku、TrustTunnel。顶层 `tunnels` 配置入口与现有入站的插件和传输也可单独选择。 |
| 20 | 构建特性对齐 | 按 Clash of Rust 使用的制品核对独立版和嵌入 Core 的 SSR、Hysteria v1、TUIC、SSH、Mieru、MASQUE 与 TrustTunnel H3。每项区分链接可识别、配置可加载、制品已编入和数据转发通过。 |
| 21 | 控制器扩展 | `external-doh-server`、控制器 mTLS、证书重载、socket 标记，以及客户端确实读取的连接链和 provider 字段。验收由调用方和部署场景决定。 |
| 22 | macOS utun 专项 | 延续已延期的任务 18，在隔离 macOS 来宾完成排除项、路由和 DNS 恢复的原生验收，分别记录 Apple silicon 和 Intel 证据。 |

## 共用验收

选定任务复用现有 Clash of Rust 集成入口和受控对端。针对范围核对控制器认证、配置、策略组、日志与连接、TCP/UDP 数据路径。默认 `/ui` 和外部客户端入口都纳入相关回归。已有能力要跑通，复现出的差异关联到具体修复项。

选定版本范围后，在 Windows x64 GNU 和 Linux x64 GNU 验收独立服务制品，并按同一源码验证 Clash of Rust 的托管制品。版本候选只递增维护号 `3 → 4`，验证 CLI、Core 和 `/version` 输出 `0.30.0-f4` 后单独提交。记录构建特性、剩余下游补丁、提交及制品摘要。

## 交付边界

Clash of Rust 接入验证使用现有 GUI/TUI/CLI 和后台，源代码工作集中在 meow-rs。托管制品沿用客户端构建方式，验收记录明确列出仍应用的补丁。独立服务制品单独验收。协作层的补丁先证明差异和复用价值，再逐项纳入可执行计划。版本和平台基线在每次验收记录中可追溯。
