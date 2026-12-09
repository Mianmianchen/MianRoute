# Loon 原生规则

[配置模板](../templates/loon.conf)适用于 Loon 3.5+，使用 Loon 原生 INI 风格 `.conf` 格式（Loon 不支持 YAML 配置文件），包含完整的策略组、规则顺序和中文注释。[规则目录](rules/)可供已有配置通过 `[Remote Rule]` 单独订阅。

## 首次设置

1. 下载 [templates/loon.conf](../templates/loon.conf) 或直接在 Loon 中导入远程配置。
2. 在 Loon 中添加单节点（`[Proxy]`）或节点订阅（`[Remote Proxy]`），并在 `PROXY` 策略组选中实际节点。模板初始将 `PROXY` 设为 `REJECT`，首次选节点前需要代理的请求会被拒绝。
3. 如需与 Egern 一致接管 APNs 推送，在 Loon App 中手动开启：**配置 → 高级配置 → 路由系统服务 → 开启「包含所有网络」与「包含 APNs」**。
4. 可在 Loon 设置中配置远程规则自动更新间隔（建议 24 小时）。本模板仅使用网络分流，无需安装 MITM 证书或插件。

## 规则文件

| 文件 | 推荐策略 | 用途 |
| --- | --- | --- |
| `ads-exceptions-cn.list`、`ads-exceptions-proxy.list` | `中国大陆` / `国外网站` | 排在 `ads.list` 之前。因 Loon 不支持对远程规则集做 `AND`/`NOT` 逻辑组合，构建时已按 MianRoute 原分流归属拆分为大陆例外与海外例外提前放行。 |
| `ads.list` | `广告` | 与 Mihomo、Egern 同源的广告与追踪域名表（`DOMAIN-SUFFIX` / `DOMAIN`）。 |
| `lan.list` | `DIRECT` | 局域网域名与私有 IPv4 网段（均带 `no-resolve`）。 |
| `proxy-priority.list` | `PROXY` | 指定海外厂商（含其大陆入口）优先代理。 |
| `cn-services.list`、`foreign-proxy.list` | `中国大陆` / `PROXY` | 公共大陆服务和指定 Steam 下载主机直连，海外游戏平台走代理。 |
| `apple-direct.list`、`apple-proxy.list` | `Apple直连` / `Apple代理` | Apple 大陆服务直连例外优先于 Apple 代理规则。六条 APNs TCP/端口/IP 逻辑规则写在模板 `[Rule]` 中（带 `no-resolve`）。 |
| `foreign-general.list` | `国外网站` | 海外通用域名分类，末尾含 `DOMAIN-SUFFIX,tw`。 |
| `cn-general.list` | `中国大陆` | 大陆通用域名分类，末尾含 `DOMAIN-SUFFIX,cn`、24 个企业裸 IP ASN（`IP-ASN,<num>,no-resolve`）以及 `GEOIP,CN`。 |

## 与 Egern 的语法差异说明

- **配置格式**：Loon 使用 `.conf` + 纯文本 `.list`，不支持 YAML。
- **规则优先级**：Loon 按 `[Rule]`（本地）> `[Plugin]`（插件）> `[Remote Rule]`（远程订阅）> `FINAL` 匹配，且域名请求优先走完所有域名规则再解析 IP。因此模板故意不将 `DOMAIN-SUFFIX,cn`、`DOMAIN-SUFFIX,tw` 或 `GEOIP,CN` 写在本地 `[Rule]` 中，而是放在 `[Remote Rule]` 末尾的对应 `.list` 文件中，避免抢在广告拦截和优先代理之前匹配。
- **广告例外**：Loon 的逻辑规则不支持包裹远程规则集，因此采用前置例外表（`ads-exceptions-cn.list`、`ads-exceptions-proxy.list`）替代 `AND/NOT` 门控。
- **域名正则**：Loon 原生域名规则仅支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`，不支持 `DOMAIN-REGEX`。构建脚本会跳过上游中的正则条目并在[构建清单](BUILD-MANIFEST.json)的 `skipped_domain_regex_counts` 中如实记录数量。
- **IPv6 配置**：模板使用 Loon 3.2.3+ 推荐的 `ip-mode = v4-only` 与 `ipv6-vif = off`，不使用已弃用的 `ipv6 = false`。
- **校验范围与内存提示**：当前 Loon 配置与规则仅经过静态语法与分流顺序校验，尚未在真机 Loon 环境下验证。`ads.list` 包含三十余万条域名规则，若在较旧的 iOS 设备上加载或更新时出现内存紧张，可先在 Loon 中关闭该远程规则或改用更轻量的广告规则。

## 本地重建与校验

从已同步的 `egern/rules` 重建 Loon 规则与清单（仅依赖 Python 3 标准库）：

```bash
python3 loon/build-rules.py
python3 loon/verify-rules.py
```

[项目使用说明](../README.md) · [构建清单](BUILD-MANIFEST.json) · [广告来源与许可](../mihomo/rules/ADS-SOURCES.md) · [Loon 官方文档](https://nsloon.app/docs/intro/)
