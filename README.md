# proxy-static-ip-guard

一个面向 AI Agent（Antigravity / Claude Code / Codex / Cursor 等）的可复用 Skill，提供两大自动化能力：

1. **DNS & WebRTC (UDP STUN) 泄漏体检**：一键检测 macOS 系统代理/TUN 状态、海外与国内分流出口 IP、IPv6、`dig` + `bash.ws` DNS 出口、原生 UDP STUN 映射，并自动扫描代理配置定位泄漏根因。
2. **静态住宅 ISP 链式代理一键配置与自动加载**：只需提供静态 ISP 信息与代理软件名称，即可自动探测最优协议（验证 `HTTP CONNECT` 与 `SOCKS5`，自动探测 `port+1`）、生成防并发限流与防 UDP 泄漏的链式配置、自动备份并写入/加载到代理软件，并校验实际生效的规则优先级与最终出口 IP。

## 支持的代理客户端

| 客户端 | 平台 | 自动化能力 |
| :--- | :--- | :--- |
| **FlClash** | macOS | 自动生成并 `node -c` 校验 JS 覆写脚本、自动备份并绑定 `database.sqlite`、支持优雅重启重载与 `config.yaml` 规则验收 |
| **Clash Verge Rev** | macOS | 自动备份并写入全局扩展脚本 `profiles/Script.js`、支持优雅重启重载与规则验收 |
| **Mihomo Party** | macOS | 自动备份并生成 `override/*.js` 覆写脚本与规则验收 |
| **Surge** | macOS | 自动生成带 `underlying-proxy` 的 `.sgmodule` 模块 |
| **Stash** | macOS / iOS | 生成带 `dialer-proxy` 的 `.stoverride` 覆写文件 |
| **Shadowrocket** | iOS | 生成 `Socks5 + Proxy Chain` 节点参数与可直接粘贴的 `[Rule]` 规则 |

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
- **单独复测规则与出口**：
  > 验证一下 Claude 的所有域名是不是都优先走了我的静态 IP

## 脚本工具

所有脚本均可在终端独立运行（仅依赖 Python 3 标准库、`curl`、`dig`、`node`）：

- `scripts/leak_audit.py` — 代理环境与 DNS / WebRTC(STUN) 泄漏体检
- `scripts/probe_static_proxy.py` — 静态 ISP 协议探测（明文 HTTP / HTTPS CONNECT / SOCKS5 及 `port+1`）
- `scripts/setup_static_proxy.py` — 多客户端链式静态代理生成、备份、安装与重载
- `scripts/verify_rules.py` — 校验实际生效配置中的规则命中顺序，并实测出口 IP 与 STUN 封锁

## 隐私与安全说明

- 所有代理凭据仅在本地通过命令行参数传递，只写入你本机代理客户端的配置目录，不会被保存到本 Skill 目录中。
- 自动修改本机客户端脚本或数据库前均会生成带时间戳的 `.bak-*` 备份文件。

## License

MIT
