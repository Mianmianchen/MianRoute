# Quantumult X 原生规则

[配置模板](../templates/quantumultx.conf)适用于 Quantumult X 1.9.0+（原生 INI 风格 `.conf` 格式，支持 macOS / iOS / iPadOS / tvOS），包含完整的策略组、规则顺序和中文注释。[规则目录](rules/)可供已有配置通过 `[filter_remote]` 单独订阅。

## 首次设置

1. 下载 [templates/quantumultx.conf](../templates/quantumultx.conf) 或直接在 Quantumult X 中导入远程配置。
2. 在 Quantumult X 中添加单节点（`[server_local]`）或节点订阅（`[server_remote]`）。
3. 将 `代理节点` 策略组从初始的 `reject` 切换为你选中的实际节点（或先在内置 `proxy` 组选中节点，再将 `代理节点` 切换为 `proxy`）。首次选节点前，需要代理的请求会被拒绝。
4. 本模板默认每 24 小时检查远程规则更新，仅使用网络分流，无需安装 MITM 证书、重写或脚本。

## 规则文件

| 文件 | 推荐 `force-policy` | 用途 |
| --- | --- | --- |
| `ads-exceptions-cn.list`、`ads-exceptions-priority.list`、`ads-exceptions-proxy.list` | `中国大陆` / `代理节点` / `国外网站` | 排在 `ads.list` 之前。因 Quantumult X 不支持对远程规则集做 `AND`/`NOT` 逻辑组合，构建时已按 MianRoute 原分流策略组拆分为三份例外提前放行，其中 10 条通配型例外正则已全部无损转为 `HOST-WILDCARD`。 |
| `ads.list` | `广告` | 与 Mihomo、Egern 同源的广告与追踪域名表（`HOST-SUFFIX` / `HOST`）。 |
| `lan.list` | `direct` | 局域网域名与私有 IPv4 网段（`IP-CIDR`）。模板同时通过 `excluded_routes` 将 RFC1918 与 CGNAT 网段绕过 TUN。无点号的内网短主机名可在本地 `[filter_local]` 补充 `host, <名>, direct`。 |
| `proxy-priority.list` | `代理节点` | 指定海外厂商（含其大陆入口）优先代理。 |
| `cn-services.list`、`foreign-proxy.list` | `中国大陆` / `代理节点` | 公共大陆服务和指定 Steam 下载主机直连，海外游戏平台（含 Epic Games 腾讯云/Akamai 下载 CDN 通配规则）走代理。 |
| `apple-direct.list`、`apple-proxy.list` | `Apple直连` / `Apple代理` | Apple 大陆服务直连例外优先于 Apple 代理规则。`apple-proxy.list` 包含 `push.apple.com` 及 5 个窄范围 APNs 推送网段（`IP-CIDR`），不含宽泛的 `17.0.0.0/8`。 |
| `foreign-general.list` | `国外网站` | 海外通用域名分类（含可精确展开的有限域正则），末尾含 `HOST-SUFFIX,tw`。 |
| `cn-general.list` | `中国大陆` | 大陆通用域名分类（含 `HOST-SUFFIX,cn`、AWS 中国区 Route53 规则、24 个企业 ASN `IP-ASN` 以及 `GEOIP,CN`）。 |

## 与 Egern 的语法及行为差异说明

- **内置保留策略名**：Quantumult X 将 `direct`、`reject`、`proxy` 作为内置保留策略名（不区分大小写），自定义策略组不可命名为 `PROXY`。因此本模板将主代理选择组命名为 `代理节点`，默认指向 `reject`（空模板安全兜底），并在候选列表中提供内置 `proxy`。
- **规则优先级**：Quantumult X 按 `[filter_local]` > `[filter_remote]` > `final` 匹配，且先匹配完所有域名规则（`HOST*`）再触发 DNS 解析匹配 IP / ASN / GeoIP 规则。因此模板不将 `host-suffix, cn`、`host-suffix, tw` 或 `geoip, cn` 写在 `[filter_local]` 中，而是放在 `[filter_remote]` 末尾的对应 `.list` 文件中，避免抢在广告拦截和优先代理之前匹配。
- **广告例外与域名正则转换**：Quantumult X 不支持对远程规则集做 `AND/NOT` 逻辑组合，因此按原目标策略组拆为前置例外表。构建脚本充分利用 Quantumult X 的 `HOST-WILDCARD` 及有限集合精确展开：`ads-exceptions`（10/10）、`foreign-proxy`（3/3）、`cn-general`（3/3）及 `foreign-general` 中绝大部分正则均已完整转换。为将总 `HOST-WILDCARD` 数量控制在 100 条以内，仅显式白名单内的 3 条 AWS Route 53 名称服务器正则（`.+\.awsdns-*`，共 950 个无普通 Web 业务的保留区）放宽为 `HOST-SUFFIX`（在[构建清单](BUILD-MANIFEST.json)中单独计入 `widened_suffix_regex_counts`，不混入 `exact_converted_regex_counts`）；其余所有仅匹配子域名的正则严格保留 `HOST-WILDCARD,?*.` 语义，极少数无界正则跳过并在构建清单中如实记录。
- **`IP-ASN` / `IP-CIDR` 无 `no-resolve` 参数**：Quantumult X 官方不支持单条规则的 `no-resolve`。域名请求仍会先走完所有 `HOST*` 规则；但**未命中任何域名规则**的冷门域名在回落到 IP 阶段解析后，若目标 IP 落在 `cn-general.list` 的 24 个大陆企业 ASN 下（包括这些企业的海外云节点 IP），也会命中 `IP-ASN` 走 `中国大陆`，而不像 Mihomo/Egern/Loon 那样仅限裸 IP 连接。
- **APNs 端口组合规则差异**：Quantumult X 没有 `PROTOCOL` / `DST-PORT` / `AND` 过滤规则，无法精确复刻 Egern 的 6 条 TCP 5223/443 APNs 逻辑规则。为避免误伤 Apple 大陆服务，`apple-proxy.list` 保留了 `push.apple.com` 与 5 个专用 APNs 窄网段，刻意不包含无端口限制的 `17.0.0.0/8`（裸连该网段其余地址仍会落入 `final, 兜底` 走代理）。
- **DNS 与 IPv6**：`[dns]` 启用 `no-ipv6` 阻断 AAAA 解析，同时不启用 `no-system`，默认沿用当前网络的系统 DNS；如需自定义或加密 DNS（DoH / DoQ），按模板注释修改即可。
- **校验范围与内存提示**：当前 Quantumult X 配置与规则仅经过静态语法与分流顺序校验，尚未在真机 Quantumult X 环境下验证。`ads.list` 含三十余万条域名规则，在 macOS 上内存充裕；在 iOS Network Extension（50 MB 内存限制）下若出现加载压力，可在 App 中关闭该远程分流规则或改用更轻量的广告列表。

## 本地重建与校验

从已同步的 `egern/rules` 重建 Quantumult X 规则与清单（仅依赖 Python 3 标准库）：

```bash
python3 quantumultx/build-rules.py
python3 quantumultx/verify-rules.py
```

[项目使用说明](../README.md) · [构建清单](BUILD-MANIFEST.json) · [广告来源与许可](../mihomo/rules/ADS-SOURCES.md) · [Quantumult X 官方配置示例](https://github.com/crossutility/Quantumult-X/blob/master/sample.conf)
