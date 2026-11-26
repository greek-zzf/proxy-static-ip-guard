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

Two core workflows: **Leak Audit** (DNS + WebRTC/STUN + split routing) and **Static ISP Auto-Setup** (probe protocol -> generate client-specific script/module -> auto-load into the proxy client -> verify active rules and live exit IP).

**Security guardrail:** Pass proxy credentials via CLI flags only. Persist credentials solely inside the user's local proxy client config/script when installing—never store personal IPs, usernames, or passwords inside skill files or shared docs.

---

## Workflow A: DNS & WebRTC Leak Audit

Run when the user asks to check DNS leaks, WebRTC leaks, STUN leaks, or proxy egress health:

```bash
python3 scripts/leak_audit.py
```

- Automatically detects active macOS proxy client (`FlClash`, `Clash Verge Rev`, `Mihomo Party`), system proxy, TUN/Fake-IP routing, overseas vs CN exit IPs, IPv6 status, `dig` + `bash.ws` DNS egress, native UDP STUN mapping, and root-cause misconfigurations in the active config.
- **Done when:** Every section outputs `PASS` / `LEAK` / `WARN` with concrete root causes.
- **If DNS leaks mainland China resolvers:** Load [references/clients-and-ios-guide.md](references/clients-and-ios-guide.md#dns-override) for exact UI/config fixes, then re-run `scripts/leak_audit.py` until zero mainland China DNS servers appear (overseas Google/Cloudflare DNS in JP/US is normal, not a leak).
- **If WebRTC/STUN leaks:** Add STUN/UDP blocking via Workflow B (or client rules) and recommend browser WebRTC protection from the reference guide.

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
# 1) Preview & validate syntax first (or proceed directly to --install if user asked to auto-load)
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
- `flclash`: Writes validated JS to `~/Library/Application Support/com.follow.clash/scripts/<id>.js`, registers/binds it in `database.sqlite` (backing up DB first, quitting FlClash before DB write if `--reload` is set), and restarts FlClash.
- `clash-verge`: Backs up and writes validated JS to Clash Verge Rev's global `profiles/Script.js` (and `--reload` restarts Clash Verge).
- `mihomo-party`: Writes validated JS to `~/Library/Application Support/mihomo-party/override/static-isp.js` and prints activation note.
- `surge`: Writes a Surge `.sgmodule` (using `underlying-proxy`) to Surge's profile directory or `--output`.
- `stash`: Writes a Stash `.stoverride` YAML file (`dialer-proxy`) to `--output` or current directory.
- `shadowrocket`: Prints ready-to-paste `[Rule]` lines and step-by-step iOS `Proxy Chain` setup (consult [references/clients-and-ios-guide.md](references/clients-and-ios-guide.md#ios-shadowrocket) for IAP/subscription tips).

Built-in invariants (preserve when customizing):
- **Small `select` front list (3–4 groups/nodes), never 50+ concurrent `url-test` chains:** Prevents static residential IP concurrency rate limits and `SSL_ERROR_SYSCALL` drops.
- **Fail-closed static group:** Contains only chained static nodes—never `DIRECT` or plain airport nodes.
- **UDP & STUN sealed:** Prepends `DOMAIN-KEYWORD,stun,REJECT`, `UDP/3478` reject, and UDP reject for all target domains and macOS desktop app processes (`Claude`, `Claude Helper*`, etc.).

- **Done when:** Backup created, generated script/module validated (`node -c` for JS clients), installed into the client's active path, and client reloaded (for desktop apps) or pasted instructions delivered (for iOS).

### Step 4: Verify Active Rules & Live Exit

After reload (and after ensuring a green front link is selected in the static group), run end-to-end verification:

```bash
python3 scripts/verify_rules.py --client auto --preset claude --expected-ip HOST_IP
```

- **Done when:**
  1. 100% of target domains match the static group as their **first** TCP rule in the client's active merged config;
  2. STUN and target UDP block rules exist and live STUN probe is `BLOCKED`;
  3. Live `https://ip.net.coffee/cdn-cgi/trace` returns `ip=<HOST_IP>` (if `SSL_ERROR_SYSCALL`, ask the user to latency-test inside the static group and pick a green front node, then re-verify).
