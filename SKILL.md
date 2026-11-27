---
name: proxy-static-ip-guard
description: >-
  Audit macOS proxy DNS and WebRTC/STUN leaks, and auto-configure chained static
  residential ISP proxies across proxy clients (FlClash, Clash Verge Rev, Mihomo
  Party, Surge, Stash, Shadowrocket). Use when checking DNS/WebRTC leaks, or when
  the user provides a static ISP IP and proxy client name to generate, auto-load,
  and verify dedicated-IP routing (e.g., Claude, OpenAI, or custom domains).
---

# Proxy Static IP & Leak Guard

Two core workflows: **Leak Audit** (DNS + WebRTC/STUN + IPv6 + split routing) and **Static ISP Auto-Setup** (probe protocol -> generate hardened script/module with unified DNS & STUN port guards -> auto-load into the proxy client -> verify active rules, DNS policy binding, and live exit IP).

**Security guardrail:** Pass proxy credentials via CLI flags only. Persist credentials solely inside the user's local proxy client config/script when installing—never store personal IPs, usernames, or passwords inside skill files or shared docs.

---

## Workflow A: DNS & WebRTC Leak Audit

Run when the user asks to check DNS leaks, WebRTC leaks, STUN leaks, or proxy egress health:

```bash
python3 scripts/leak_audit.py
```

- Automatically detects active macOS proxy client (`FlClash`, `Clash Verge Rev`, `Mihomo Party`), system proxy, TUN/Fake-IP routing, overseas vs CN exit IPs, IPv6 status, `dig` + `bash.ws` DNS egress, native UDP STUN mapping, and root-cause misconfigurations in the active merged config (including GUI DNS override conflicts, unguarded `GEOIP,CN,DIRECT`, `stun.*` in `fake-ip-filter`, and non-empty `fallback`).
- **Done when:** Every section outputs `PASS` / `LEAK` / `WARN` with concrete root causes.
- **If DNS leaks or GUI DNS override shadows script DNS:** When using Workflow B's script-managed DNS, have the user **turn OFF FlClash GUI「覆写 DNS」** so `config.dns` from the script takes effect (single source of truth). For non-script manual UI fixes, load [references/clients-and-ios-guide.md](references/clients-and-ios-guide.md#dns-override). Re-run `scripts/leak_audit.py` until zero mainland China DNS servers appear.

---

## Workflow B: Static ISP Auto-Setup & Auto-Load

### Step 1: Collect Required Inputs (Ask Only What Is Missing)

Before probing or writing config, ensure you have these 4 items:
1. **Proxy client name:** e.g. `flclash`, `clash-verge`, `mihomo-party`, `surge`, `stash`, or `shadowrocket`. If omitted on macOS, let the script auto-detect running/installed clients (`--client auto`) and confirm with the user.
2. **Static ISP credentials:** `HOST:PORT:USER:PASS` (or `HOST:PORT`). Protocol is optional—Step 2 probes it automatically.
3. **Target service / domains:** Preset (`claude`, `openai`, `custom`) and any extra domains or desktop apps to route exclusively through the static IP.
4. **Preferred front hop (optional):** Region/group name for the airport front proxy (e.g. `US`, `JP`, `Proxies`). Defaults to scanning the client's existing groups (`US, Proxies, JP`).

### Step 2: Probe Protocol & HTTPS Tunnel

Always probe before generating config—many vendors serve `HTTP` on `port` (which may fail `HTTPS CONNECT`) and `SOCKS5` on `port + 1` (e.g. `12323` -> `12324`):

```bash
python3 scripts/probe_static_proxy.py \
  --proxy "HOST:PORT:USER:PASS" \
  --check-next-port
```

- **Done when:** A protocol + port passes **both** plain HTTP geolocation lookup and an HTTPS tunnel check (`https://ip.net.coffee/cdn-cgi/trace`). Prefer `socks5` over `http` whenever both pass.

### Step 3: Generate & Auto-Load Into the Proxy Client

Run `setup_static_proxy.py` with the verified protocol/port and target client:

```bash
# 1) Preview & validate syntax first
python3 scripts/setup_static_proxy.py \
  --client flclash \
  --type socks5 --server HOST --port PORT --user USER --password PASS \
  --preset claude --fronts US,Proxies,JP --dry-run

# 2) Auto-install (creates timestamped backup, validates JS with `node -c`, binds script, optionally reloads app)
python3 scripts/setup_static_proxy.py \
  --client flclash \
  --type socks5 --server HOST --port PORT --user USER --password PASS \
  --preset claude --fronts US,Proxies,JP --install --reload
```

Supported `--client` targets:
- `auto`: Auto-detect installed/running macOS client (`flclash`, `clash-verge`, `mihomo-party`, `surge`).
- `flclash`: Writes validated JS to `~/Library/Application Support/com.follow.clash/scripts/<id>.js`, registers/binds it in `database.sqlite` (backing up DB + previous script first), and restarts FlClash when `--reload` is passed. **Remind the user to turn OFF FlClash GUI「工具/设置 → DNS → 覆写 DNS」** so the script's unified `config.dns` is not overwritten.
- `clash-verge`: Backs up and writes validated JS to Clash Verge Rev's global `profiles/Script.js` (`--reload` restarts Clash Verge).
- `mihomo-party`: Writes validated JS to `~/Library/Application Support/mihomo-party/override/static-isp-*.js`.
- `surge`: Writes a Surge `.sgmodule` (`underlying-proxy` + full STUN port guards) to Surge's profile directory or `--output`.
- `stash`: Writes a Stash `.stoverride` YAML file (`dialer-proxy` + unified DNS & STUN port guards).
- `shadowrocket`: Prints ready-to-paste `[Rule]` lines (with STUN port guards) and iOS `Proxy Chain` setup; load [references/clients-and-ios-guide.md](references/clients-and-ios-guide.md#ios-shadowrocket) for IAP/subscription tips.

Hardening invariants encoded in the generator (preserve when customizing):
- **Unified script-managed DNS (`config.dns`) & `config.ipv6 = false`:** Single source of truth for `fake-ip`, `respect-rules: true`, trimmed `fake-ip-filter` (LAN/localhost only, no `stun.*` bypass), overseas default DoH (`dns.google` / `cloudflare-dns.com`), CN bootstrap DoH (`doh.pub` / `dns.alidns.com`), `geosite:cn` CN DoH, and **empty `fallback: []` + `direct-nameserver: []`**.
- **Per-domain DoH pinned to static group (`#<staticGroup>`):** Every target domain and exact host in `nameserver-policy` uses `https://1.1.1.1/dns-query#<staticGroup>` and `https://8.8.8.8/dns-query#<staticGroup>` so target DNS egress matches HTTPS egress 100%, while normal overseas traffic stays fast on the default airport node.
- **Full STUN/STUNS port blocking (TCP + UDP):** Prepends `DOMAIN-KEYWORD,stun,REJECT`, `DST-PORT,3478,REJECT`, `DST-PORT,5349,REJECT`, `DST-PORT,19302-19309,REJECT` (blocking IP-direct STUN probes too), plus UDP reject for all target domains and desktop app processes.
- **Auto-rewrite `GEOIP,CN,DIRECT` -> `GEOIP,CN,DIRECT,no-resolve`:** Prevents trailing subscription `GEOIP` rules from forcing local DNS lookups on unknown domains.
- **Small `select` front list (3–4 groups/nodes), fail-closed:** Prevents static IP concurrency rate limits (`SSL_ERROR_SYSCALL`) and never falls back to `DIRECT` or plain airport nodes.

- **Done when:** Backup created, generated script/module validated (`node -c` for JS clients), installed into the client's active path, FlClash GUI「覆写 DNS」is OFF, and client reloaded.

### Step 4: Verify Active Rules, DNS Binding & Live Exit

After reload (and ensuring a green front link is selected in the static group), run end-to-end verification:

```bash
python3 scripts/verify_rules.py --client auto --preset claude --expected-ip HOST_IP
```

- **Done when:**
  1. 100% of target domains match the static group as their **first** TCP rule in the client's active merged config;
  2. All 4 STUN rules (`stun`, `3478`, `5349`, `19302-19309`) + target process UDP reject exist, and zero bare `GEOIP,CN,DIRECT` rules remain;
  3. Active `config.yaml` confirms `ipv6: false`, `respect-rules: true`, empty `fallback`, and every target domain pinned to `#<staticGroup>` in `dns.nameserver-policy` (catching forgotten GUI「覆写 DNS」disable);
  4. Live `https://ip.net.coffee/cdn-cgi/trace` returns `ip=<HOST_IP>` and live STUN probe is `BLOCKED`.
