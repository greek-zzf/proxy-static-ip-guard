# proxy-static-ip-guard

一个面向 AI Agent（Antigravity / Claude Code / Codex / Cursor 等）的可复用 Skill，提供两大自动化能力：

1. **DNS & WebRTC (UDP STUN) 泄漏体检**：一键检测 macOS 系统代理/TUN 状态、海外与国内分流出口 IP、IPv6、`dig` + `bash.ws` DNS 出口、原生 UDP STUN 映射，并自动扫描代理配置定位泄漏根因（含 GUI 覆写冲突、未加 `no-resolve` 的 `GEOIP`、`fallback` 泄漏等）。
2. **静态住宅 ISP 链式代理一键配置与自动加载**：只需提供静态 ISP 信息与代理软件名称，即可自动探测最优协议（验证 `HTTP CONNECT` 与 `SOCKS5`，自动探测 `port+1`）、生成**单一配置源防泄漏加固脚本**（脚本托管 `config.dns` + `ipv6: false`、目标域名专属 `#静态出口` DoH 同源解析、STUN 全端口 `3478/5349/19302-19309` TCP+UDP 封堵、`GEOIP,CN,DIRECT` 自动补 `no-resolve`、防并发限流精简前置）、自动备份并写入/加载到代理软件，并校验实际生效的规则优先级、DNS 策略绑定与最终出口 IP。

## 流量与 DNS 分流线路

![proxy-static-ip-guard 流量与 DNS 分流线路图](./assets/routing-architecture.jpg)

## 支持的代理客户端

| 客户端 | 平台 | 自动化能力 |
| :--- | :--- | :--- |
| **FlClash** | macOS | 自动生成并 `node -c` 校验加固版 JS 覆写脚本（统一托管 DNS + 路由 + STUN 封堵）、自动备份并绑定 `database.sqlite`、支持优雅重启重载与 `config.yaml` 全项验收 |
| **Clash Verge Rev** | macOS | 自动备份并写入全局扩展脚本 `profiles/Script.js`、支持优雅重启重载与全项验收 |
| **Mihomo Party** | macOS | 自动备份并生成 `override/*.js` 覆写脚本与全项验收 |
| **Surge** | macOS | 自动生成带 `underlying-proxy` 与 STUN 全端口拦截的 `.sgmodule` 模块 |
| **Stash** | macOS / iOS | 生成带 `dialer-proxy`、专属 DoH 与 STUN 封堵的 `.stoverride` 覆写文件 |
| **Shadowrocket** | iOS | 生成 `Socks5 + Proxy Chain` 节点参数与可直接粘贴的 `[Rule]` 规则（含 STUN 端口封堵） |

## 核心加固特性

- **HTTPS 与 DNS 100% 同出口**：目标服务域名在 `dns.nameserver-policy` 中自动绑定到 `https://1.1.1.1/dns-query#<静态出口>` 与 `https://8.8.8.8/dns-query#<静态出口>`，同时普通海外站点仍走机场默认海外 DoH，不拖慢日常速度。
- **单一配置源托管 DNS**：脚本统一接管 `config.dns` 与 `config.ipv6 = false`，精简 `fake-ip-filter`（移除 `stun.*` 放行），清空 `fallback` / `direct-nameserver`（在 FlClash 中关闭 GUI「覆写 DNS」即可完全生效，刷新订阅不丢失）。
- **STUN/WebRTC 全端口封堵**：同时拦截 `DOMAIN-KEYWORD,stun` 与 `3478`、`5349`、`19302-19309`（TCP + UDP），防止直连 IP 形式的 STUN/STUNS 绕过；桌面端额外按进程名封堵全部 UDP。
- **`GEOIP,CN,DIRECT` 自动补 `no-resolve`**：合并订阅规则时自动补全 `,no-resolve`，避免未知域名触发本地真实 DNS 查询。

## 安装

### 方式一：使用 `skills` CLI（推荐）

```bash
npx skills add greek-zzf/proxy-static-ip-guard
```

### 方式二：手动克隆并链接

```bash
git clone https://github.com/greek-zzf/proxy-static-ip-guard.git
ln -s "$(pwd)/proxy-static-ip-guard" ~/.agents/skills/proxy-static-ip-guard
```

## 使用示例（直接向你的 AI Agent 提问）

- **排查泄漏**：
  > 帮我检查一下当前的 DNS 和 WebRTC 有没有泄漏
- **配置并自动加载静态 ISP**：
  > 我用的是 FlClash（或 Clash Verge / Surge），静态 IP 是 `HOST:PORT:USER:PASS`，帮我配好给 Claude 专用并自动加载
- **单独复测规则、DNS 绑定与出口**：
  > 验证一下 Claude 的所有域名和 DNS 是不是都走了我的静态 IP

## 脚本工具

所有脚本均可在终端独立运行（仅依赖 Python 3 标准库、`curl`、`dig`、`node`）：

- `scripts/leak_audit.py` — 代理环境与 DNS / WebRTC(STUN) / IPv6 泄漏体检与配置扫描
- `scripts/probe_static_proxy.py` — 静态 ISP 协议探测（明文 HTTP / HTTPS CONNECT / SOCKS5 及 `port+1`）
- `scripts/setup_static_proxy.py` — 多客户端加固版链式静态代理生成、备份、安装与重载
- `scripts/verify_rules.py` — 校验实际生效配置中的规则顺序、STUN 端口封堵、`no-resolve`、DNS 同源绑定，并实测出口 IP 与 STUN 拦截

## 隐私与安全说明

- 所有代理凭据仅在本地通过命令行参数传递，只写入你本机代理客户端的配置目录，不会被保存到本 Skill 目录中。
- 自动修改本机客户端脚本或数据库前均会生成带时间戳的 `.bak-*` 备份文件。

## License

MIT
