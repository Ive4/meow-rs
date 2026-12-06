# FlClashX Rust Core 能力基线

这份矩阵记录 Go 兼容性与小火箭功能的实现起点。状态以锁定构建的代码、依赖图和已有验收记录为依据。节点链接能否转换、配置能否加载、流量能否转发分别判断。

## 版本与证据

| 对象 | 锁定版本 | 核对入口 |
| --- | --- | --- |
| FlClashX | `6b0ba06160c6eed40aa682b8d1e6c03396d10409` | 对该提交读取 `build_config.yaml`、`core/meow-release.json` 和 `rewrite/acceptance/`，以已提交版本为基线。 |
| Go mihomo | `v1.19.34`，子模块 `85f7521025906584e60bbfefa1317787457f48ed` | FlClashX 的 `build_config.yaml`、`core/Clash.Meta` gitlink 和子模块的 `adapter/parser.go`。 |
| Rust Core | `v0.30.0-f.2`，`fc3bc4db193fda13bfe382f19ea3954d60091f5d` | FlClashX 的 `core/meow-release.json` 与本仓库基线提交一致。实际构建清单位于 [FlClash 集成 crate](../integrations/flclash/Cargo.toml)，发布资产见 [Core 集成手册](flclash-core.md)。 |

状态含义

- **已实现**表示锁定源码中已有对应入口和行为。平台或制品的运行证据另行记录。
- **构建未启用**表示源码已有实现，FlClash Core 的依赖特性未启用它。
- **部分兼容**表示已有可用入口或部分行为，表中列出仍缺的范围。
- **尚缺**表示在锁定基线的相关配置、运行时或客户端入口中未找到相应实现。

## Go 兼容性与诊断

| 能力 | 状态 | 已核对的实现和差异 |
| --- | --- | --- |
| 常用出站与规则分流 | 已实现 | FlClash Core 编入 SS、Trojan、VMess、VLESS、Hysteria2、AnyTLS 等出站，使用 meow-rs 的规则与策略组。具体选项见 [出站指南](../website/guide/proxies.md)与[集成依赖](../integrations/flclash/Cargo.toml)。 |
| WireGuard 出站 | 构建未启用 | [配置解析](../crates/meow-config/src/proxy_parser.rs#L1434)提供标准出站，缺少特性时返回构建缺口。FlClash Core 的锁定依赖图没有 `meow-config/wireguard`。现有[配置测试](../crates/meow-config/tests/wireguard_config_test.rs)和[回环对端测试](../crates/meow-listener/tests/wireguard_listener.rs)可复用。节点自带 DNS 和 AmneziaWG 属于[已记录的差异](wireguard.md#known-limitations-phase-1)。 |
| 连接排查 | 部分兼容 | [连接详情](mihomo-api-compatibility.md#meow-rs-extensions)已有规则、代理链和可选注记，[DNS 结果 API](../crates/meow-api/src/routes.rs#L2002)返回缓存快照。一次排查仍需把实际连接的解析、选路和失败阶段关联起来。仅凭缓存中的同名记录无法证明该次连接使用了该答案。 |
| 规则试算 | 部分兼容 | [路由引擎](../crates/meow-tunnel/src/tunnel.rs#L878)已有基于路由快照且可关闭命中记账的内部探测。在基线的[规则 API](../website/reference/rest-api.md#rules)和 [CLI](../website/guide/meow-cli.md)中未找到试算入口。内部探测会按路径条件补齐元数据，其行为仍需通过对照测试确认。 |
| UDP 连接可见性 | 部分兼容 | [流量账本](adr/0015-traffic-ledger.md)累计 UDP 流量，[`/connections`](mihomo-api-compatibility.md#panel-runtime-api)当前只列出已登记的连接，缺少独立的 UDP 会话展示及其关闭生命周期。 |
| TUIC | 尚缺出站 | Go 解析器有 `tuic` 分支，Rust [链接编解码器](../integrations/flclash/profile-codec/src/links.rs#L263)可转换链接，Rust [出站解析器](../crates/meow-config/src/proxy_parser.rs#L1504)无对应适配器分支。 |
| ShadowsocksR | 尚缺出站 | Go 解析器有 `ssr` 分支，Rust [编解码器](../integrations/flclash/profile-codec/src/links.rs#L84)识别分享链接，Rust 出站解析器无对应分支。 |
| Hysteria v1 | 尚缺出站 | Go 将 `hysteria` 和 `hysteria2` 分开创建适配器。Rust [链接编解码器](../integrations/flclash/profile-codec/src/links.rs#L314)识别 v1，出站解析器只有 [Hysteria2](../crates/meow-config/src/proxy_parser.rs#L1406)。 |
| SSH | 尚缺出站 | Go 解析器有 `ssh` 分支，Rust 出站解析器无对应分支。 |
| Mieru | 尚缺出站 | Go 解析器有 `mieru` 分支，Rust [链接编解码器](../integrations/flclash/profile-codec/src/links.rs#L297)可转换链接，Rust 出站解析器无对应分支。 |
| 桌面 TUN | 部分兼容 | [TUN 文档](tun.md)分别记录 Windows、macOS、Linux 的实现和验证。Linux 提供系统 TCP 栈和 lwIP。Windows 和 macOS 使用 lwIP，Go 的 `gvisor` 等设置有映射差异。 |
| 移动 TUN | 部分兼容 | Android 和 HarmonyOS 有[平台绑定](flclash-core.md)与 [lwIP 转发桥](../integrations/flclash/src/mobile_tun.rs#L178)。设备授权、文件描述符和出站 socket 豁免需要目标设备证据。FlClash Core 资产清单未列 iOS 产物，FlClashX 的 iOS 候选需单独验收。 |
| 监听配置热更新 | 部分兼容 | 独立内核 [`PUT /configs`](mihomo-api-compatibility.md#panel-runtime-api)可重载代理、规则和部分 TUN 配置。普通监听器有启动快照限制。FlClash 的[外部控制器](../integrations/flclash/src/engine.rs#L919)要求走宿主配置入口。 |
| GeoData 热替换 | 部分兼容 | [GeoData](specs/geodata-subsection.md)已有按引用加载和定期更新路径，[`POST /configs/geo`](mihomo-api-compatibility.md#deliberate-gaps)缺运行时替换事务。 |

## 小火箭功能

[Shadowrocket 功能和版本记录](https://apps.apple.com/us/app/shadowrocket/id932747118)列有请求记录、可更新的模块、Wi-Fi 场景、URL 重写和 Map Local。请求记录对应上表的连接排查。规则试算是基于 meow-rs 现有匹配器拟扩展的能力。

| 能力 | 状态 | 已核对的实现和差异 |
| --- | --- | --- |
| Shadowrocket `.conf` 导入 | 尚缺 | 已有 [Clash YAML 订阅解析](../crates/meow-config/src/subscription.rs#L317)和[节点分享链接解码](../integrations/flclash/profile-codec/src/links.rs#L53)。在锁定的配置入口中未找到对 `.conf` 分段语法的转换。 |
| 配置模块 | 部分兼容 | FlClash Core 已有[配置叠加](../integrations/flclash/src/profile.rs#L78)、[多配置合并](../integrations/flclash/src/fusion.rs#L969)及可复用的[规则集](../website/guide/providers.md#rule-providers)。模块启停、覆盖预览和模块更新的生效事务仍待实现。 |
| Wi-Fi 场景 | 部分兼容 | FlClashX 的 Flutter 客户端在 `lib/providers/actions/setup.dart` 的 `syncSuspend` 支持排除 SSID 时暂停监听，`test/providers/setup_action_test.dart` 有离开后恢复的测试。Rust 重写端的目标是按场景选择策略或配置，尚未找到对应入口。 |
| URL 重写 | 尚缺 | [HTTP 入站](../crates/meow-listener/src/http_proxy.rs)处理 HTTP 代理请求，锁定配置入口未找到可声明的 URL 重写规则。 |
| Map Local | 尚缺 | [DNS 本地响应规则](../website/guide/dns.md#ordered-response-rules)处理 DNS 问答。锁定配置和 HTTP 入站未找到为匹配的 HTTP 请求返回本地响应的功能。 |
| HTTPS 解密、脚本 | 设计待决 | 分别记录为待确认的能力。运行范围、证书信任、脚本执行权限与对应验收条件需在设计中分别确认。 |

## 平台验收证据

FlClashX 的 `rewrite/acceptance/legacy-platforms.md`、`platforms.json` 和 `desktop-release.md` 区分历史行为、候选包检查和目标设备验收。基线中 Windows 有候选包与静态检查证据，ARM64 包另有交叉构建和测试签名检查。macOS 的原生安装及签名验收仍有待完成的条目。移动端绑定和安装、授权、转发各自需要证据。

FlClashX 的 `rewrite/src-tauri/README.md` 记录了通过 `FLCLASH_TEST_CORE` 使用本地构建 Core 的集成测试入口。[Core IPC 测试](../integrations/flclash/tests/process_ipc.rs)使用 Cargo 构建出的真实进程，可用于验证解析、会话配置和实际数据转发链路。

## 基线复核

以下命令复核 Windows x64 FlClash Core 锁定构建的 `meow-config` 特性图。

```powershell
cargo +1.98.1-x86_64-pc-windows-msvc tree --manifest-path integrations/flclash/Cargo.toml --locked --offline -e features -i meow-config
```

基线输出包含 `default`、`anytls`、`trusttunnel` 和各已编入的默认特性，未出现 `wireguard`。这项检查证明构建开关现状。转发能力由目标构建的运行测试验收。
