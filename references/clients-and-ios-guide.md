# Client Paths, DNS UI, Kill Switch & iOS Reference

Consult this reference when guiding manual UI tweaks, toggling FlClash GUI DNS override, Kill Switch hardening, or mobile Shadowrocket setup.

---

## 1. Desktop Client Locations (macOS)

| Client | Data Directory | Active Merged Config | Override Script / Module |
| :--- | :--- | :--- | :--- |
| **FlClash** | `~/Library/Application Support/com.follow.clash/` | `config.yaml` | `scripts/<id>.js` + `database.sqlite` (`scripts`, `profiles.overwrite_type='script'`) |
| **Clash Verge Rev** | `~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/` (legacy: `io.github.zzzgydi.clash-verge`) | `clash-verge.yaml` | `profiles/Script.js` (global extended script) |
| **Mihomo Party** | `~/Library/Application Support/mihomo-party/` | `work/config.yaml` | `override/*.js` |
| **Surge** | `~/Library/Application Support/Surge/Profiles/` | `*.conf` | `*.sgmodule` (`underlying-proxy`) |

---

## 2. DNS Override Strategy in Client UI {#dns-override}

### Preferred Mode (Script-Managed Single Source of Truth)
When using `setup_static_proxy.py` (which writes full `config.dns`, `config.ipv6 = false`, and per-domain `#<staticGroup>` DoH policies):
- **FlClash:** Open **工具（或设置）→ DNS** and **TURN OFF 「覆写 DNS」**.
  - *Why:* FlClash applies GUI「覆写 DNS」*after* the override script, silently overwriting `config.dns` and wiping target `#<staticGroup>` DoH bindings. Turning GUI DNS override off keeps routing, UDP blocks, and DNS policies synced in one script across subscription refreshes.

### Fallback Mode (Manual GUI DNS Fix Without Override Script)
Only when the user is running Leak Audit without a JS override script:
1. Open FlClash **工具（或设置）→ DNS** and turn **ON 「覆写 DNS」**
2. Configure:
   - **遵循规则** (`respect-rules`): **ON**
   - **默认域名服务器** (`default-nameserver`, plain IPs): `223.5.5.5`, `119.29.29.29`
   - **代理域名服务器** (`proxy-server-nameserver`, subtitle *用于解析代理节点的域名*): `https://doh.pub/dns-query`, `https://dns.alidns.com/dns-query`
   - **域名服务器** (`nameserver`): `https://dns.google/dns-query`, `https://cloudflare-dns.com/dns-query`
   - **域名服务器策略** (`nameserver-policy`): `geosite:cn` → `https://doh.pub/dns-query`

---

## 3. Browser WebRTC & Kill Switch Hardening

- **Browser WebRTC:**
  - Chrome / Edge: Install **WebRTC Leak Prevent** or **uBlock Origin** (*Prevent WebRTC from leaking local IP addresses*).
  - Brave: Settings → Privacy and security → WebRTC IP handling policy → **Disable non-proxied UDP**.
  - Firefox: `about:config` → `media.peerconnection.enabled = false`.
- **Kill Switch (when proxy client exits):**
  - **Browser (ZeroOmega / SwitchyOmega):** Pin the dedicated profile or target domains to `127.0.0.1:<mixed-port>` instead of System Proxy; exiting the proxy client immediately fails closed.
  - **Desktop App (macOS LuLu / Little Snitch):** Restrict `Claude` (or target app) from connecting directly via physical NICs (`en0`/`en1`). Without a firewall, `Cmd+Q` the app before quitting/restarting the proxy client.

---

## 4. iPhone Shadowrocket Setup {#ios-shadowrocket}

1. Shadowrocket home → **`+`** → create static node:
   - **Type:** `Socks5` (prefer verified SOCKS5 port over HTTP)
   - **Address / Port / User / Password:** static ISP credentials
   - **Remarks:** `Claude静态ISP` (or service name)
   - Scroll down → **「代理通过」** (`Proxy Chain`) → choose a stable airport node as the front hop → save.
2. **Subscribing in-app (e.g. Claude iOS IAP):**
   - Force-quit the target App first;
   - Select the static node, temporarily switch bottom **全局路由** to **「代理」** (Global), confirm exit IP at `https://ip.net.coffee/`, then open the App to subscribe;
   - Pair US static IP with a US Apple ID + US Gift Card balance, and turn off **iCloud Private Relay**.
3. **Daily Split Routing:**
   - Switch **全局路由** back to **「配置」**, pick a normal airport node on home, then paste the generated `[Rule]` lines (including `DEST-PORT` STUN blocks) at the top of `[Rule]` in **配置 → active `.conf` → 编辑纯文本**.
