#!/usr/bin/env python3
"""Generate, validate, and auto-load hardened chained static ISP configs across proxy clients."""

import argparse
import json
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

HOME = pathlib.Path.home()
APP_SUPPORT = HOME / "Library/Application Support"

CLIENT_DIRS = {
    "flclash": [APP_SUPPORT / "com.follow.clash"],
    "clash-verge": [
        APP_SUPPORT / "io.github.clash-verge-rev.clash-verge-rev",
        APP_SUPPORT / "io.github.zzzgydi.clash-verge",
    ],
    "mihomo-party": [APP_SUPPORT / "mihomo-party"],
    "surge": [APP_SUPPORT / "Surge/Profiles"],
}

PRESETS = {
    "claude": {
        "group": "🔒 Claude 静态出口",
        "node_remark": "Claude静态ISP",
        "domains": [
            "claude.ai",
            "claude.com",
            "claude.dev",
            "claude.app",
            "clau.de",
            "anthropic.com",
            "claudeusercontent.com",
            "claudemcpclient.com",
            "claudemcpcontent.com",
            "sentry.io",
            "statsigapi.net",
            "siftscience.com",
            "net.coffee",
        ],
        "exact": [
            "challenges.cloudflare.com",
            "servd-anthropic-website.b-cdn.net",
            "anthropic.auth0.com",
            "anthropic-com.ghost.io",
            "anthropic.com.cdn.cloudflare.net",
            "api-iam.intercom.io",
            "nexus-websocket-a.intercom.io",
            "us5.datadoghq.com",
            "r.stripe.com",
            "fcmtoken.googleapis.com",
        ],
        "cidrs": [
            "34.8.0.0/16",
        ],
        "processes": [
            "Claude",
            "Claude Helper",
            "Claude Helper (Renderer)",
            "Claude Helper (GPU)",
            "Claude Helper (Plugin)",
            "com.anthropic.claude",
        ],
    },
    "openai": {
        "group": "🔒 OpenAI 静态出口",
        "node_remark": "OpenAI静态ISP",
        "domains": [
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "oaistatsig.com",
            "auth0.openai.com",
            "net.coffee",
        ],
        "exact": ["challenges.cloudflare.com"],
        "cidrs": [],
        "processes": ["ChatGPT", "ChatGPT Helper"],
    },
    "custom": {
        "group": "🔒 静态 ISP 出口",
        "node_remark": "StaticISP",
        "domains": ["net.coffee"],
        "exact": ["challenges.cloudflare.com"],
        "cidrs": [],
        "processes": [],
    },
}


def detect_client():
    res = subprocess.run(["pgrep", "-afil", "-i", "flclash|clash-verge|mihomo-party|surge"], capture_output=True, text=True)
    procs = (res.stdout or "").lower()
    for client, pattern in [
        ("flclash", "flclash"),
        ("clash-verge", "clash-verge"),
        ("mihomo-party", "mihomo-party"),
        ("surge", "surge"),
    ]:
        if pattern in procs and any(p.exists() for p in CLIENT_DIRS[client]):
            return client
    for client in ("flclash", "clash-verge", "mihomo-party", "surge"):
        if any(p.exists() for p in CLIENT_DIRS[client]):
            return client
    return None


def get_client_dir(client):
    for p in CLIENT_DIRS.get(client, []):
        if p.exists():
            return p
    return CLIENT_DIRS[client][0] if client in CLIENT_DIRS else None


def backup_file(path):
    if path.exists():
        ts = time.strftime("%Y%m%d-%H%M%S")
        bak = path.with_name(f"{path.name}.bak-{ts}")
        shutil.copy2(path, bak)
        return bak
    return None


def validate_js_syntax(js_code):
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=True) as tf:
        tf.write(js_code)
        tf.flush()
        res = subprocess.run(["node", "-c", tf.name], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"node syntax check failed:\n{res.stderr}")


def render_mihomo_js(proxy_type, server, port, user, password, group_name, fronts, domains, exact, processes, cidrs):
    proxy_obj = {"type": proxy_type, "server": server, "port": port}
    if user:
        proxy_obj["username"] = user
    if password:
        proxy_obj["password"] = password

    return f"""const staticProxy = {json.dumps(proxy_obj, ensure_ascii=False, indent=2)};

const staticGroup = {json.dumps(group_name, ensure_ascii=False)};
const chainPrefix = "🔗 静态链路 · ";

const targetDomains = {json.dumps(domains, ensure_ascii=False, indent=2)};

const targetExact = {json.dumps(exact, ensure_ascii=False, indent=2)};

const targetCidrs = {json.dumps(cidrs, ensure_ascii=False, indent=2)};

const targetProcesses = {json.dumps(processes, ensure_ascii=False, indent=2)};

const preferredFronts = {json.dumps(fronts, ensure_ascii=False, indent=2)};

function main(config) {{
  const list = (v) => (Array.isArray(v) ? v : []);
  const isChain = (name) => typeof name === "string" && name.startsWith(chainPrefix);

  const baseProxies = list(config.proxies).filter(
    (p) => p && typeof p.name === "string" && !isChain(p.name)
  );
  const existingGroups = list(config["proxy-groups"]).filter(
    (g) => g && g.name !== staticGroup
  );
  const existingGroupNames = new Set(existingGroups.map((g) => g.name));
  const existingProxyNames = new Set(baseProxies.map((p) => p.name));

  let activeFronts = preferredFronts.filter(
    (name) => existingGroupNames.has(name) || existingProxyNames.has(name)
  );
  if (activeFronts.length === 0 && existingGroups.length > 0) {{
    activeFronts = [existingGroups[0].name];
  }}
  if (activeFronts.length === 0) return config;

  const chains = activeFronts.map((name) =>
    Object.assign({{}}, staticProxy, {{
      name: chainPrefix + name,
      "dialer-proxy": name,
    }})
  );
  const chainNames = chains.map((p) => p.name);

  config.proxies = baseProxies.concat(chains);

  const staticSelectGroup = {{
    name: staticGroup,
    type: "select",
    proxies: chainNames,
  }};
  config["proxy-groups"] = [staticSelectGroup].concat(existingGroups);

  const rejectUdp = (kind, val) => "AND,((NETWORK,UDP),(" + kind + "," + val + ")),REJECT";
  const rules = [
    "DOMAIN-KEYWORD,stun,REJECT",
    "DST-PORT,3478,REJECT",
    "DST-PORT,5349,REJECT",
    "DST-PORT,19302-19309,REJECT",
  ]
    .concat(targetDomains.map((d) => rejectUdp("DOMAIN-SUFFIX", d)))
    .concat(targetExact.map((d) => rejectUdp("DOMAIN", d)))
    .concat(targetCidrs.map((c) => "AND,((NETWORK,UDP),(IP-CIDR," + c + ",no-resolve)),REJECT"))
    .concat(targetProcesses.map((p) => rejectUdp("PROCESS-NAME", p)))
    .concat(targetProcesses.map((p) => "PROCESS-NAME," + p + "," + staticGroup))
    .concat(targetDomains.map((d) => "DOMAIN-SUFFIX," + d + "," + staticGroup))
    .concat(targetExact.map((d) => "DOMAIN," + d + "," + staticGroup))
    .concat(targetCidrs.map((c) => "IP-CIDR," + c + "," + staticGroup + ",no-resolve"));

  const originalRules = list(config.rules)
    .filter((r) => typeof r === "string")
    .map((r) => (/^\\s*GEOIP\\s*,\\s*CN\\s*,\\s*DIRECT\\s*$/i.test(r) ? "GEOIP,CN,DIRECT,no-resolve" : r));
  config.rules = [...new Set(rules.concat(originalRules))];

  // Unified anti-leak DNS (disable FlClash GUI "Override DNS" so this takes effect)
  const staticDoh = [
    "https://1.1.1.1/dns-query#" + staticGroup,
    "https://8.8.8.8/dns-query#" + staticGroup,
  ];
  const policy = {{
    "geosite:cn": "https://doh.pub/dns-query",
  }};
  targetDomains.forEach((d) => {{
    policy["+." + d] = staticDoh;
  }});
  targetExact.forEach((d) => {{
    policy[d] = staticDoh;
  }});

  config.ipv6 = false;
  config.dns = {{
    enable: true,
    ipv6: false,
    "prefer-h3": false,
    "respect-rules": true,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-filter": [
      "*.lan",
      "*.local",
      "*.home.arpa",
      "localhost",
      "localhost.ptlogin2.qq.com",
    ],
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": [
      "https://doh.pub/dns-query",
      "https://dns.alidns.com/dns-query",
    ],
    nameserver: [
      "https://dns.google/dns-query",
      "https://cloudflare-dns.com/dns-query",
    ],
    "nameserver-policy": policy,
    "direct-nameserver": [],
    fallback: [],
  }};

  return config;
}}
"""


def render_surge_module(proxy_type, server, port, user, password, node_remark, front, domains, exact, processes, cidrs):
    surge_type = "socks5" if proxy_type == "socks5" else "http"
    creds = f", {user}, {password}" if (user or password) else ""
    lines = [
        f"#!name={node_remark} Chained Static ISP",
        "#!desc=Route selected service traffic via front proxy -> static residential ISP with STUN/UDP guards",
        "",
        "[Proxy]",
        f"{node_remark} = {surge_type}, {server}, {port}{creds}, underlying-proxy={front}, udp-relay=false",
        "",
        "[Rule]",
        "DOMAIN-KEYWORD,stun,REJECT",
        "DEST-PORT,3478,REJECT",
        "DEST-PORT,5349,REJECT",
        "DEST-PORT,19302-19309,REJECT",
    ]
    for p in processes:
        lines.append(f"AND,((PROTOCOL,UDP),(PROCESS-NAME,{p})),REJECT")
        lines.append(f"PROCESS-NAME,{p},{node_remark}")
    for d in domains:
        lines.append(f"AND,((PROTOCOL,UDP),(DOMAIN-SUFFIX,{d})),REJECT")
        lines.append(f"DOMAIN-SUFFIX,{d},{node_remark}")
    for d in exact:
        lines.append(f"AND,((PROTOCOL,UDP),(DOMAIN,{d})),REJECT")
        lines.append(f"DOMAIN,{d},{node_remark}")
    for c in cidrs:
        lines.append(f"AND,((PROTOCOL,UDP),(IP-CIDR,{c},no-resolve)),REJECT")
        lines.append(f"IP-CIDR,{c},{node_remark},no-resolve")
    return "\n".join(lines) + "\n"


def render_stash_override(proxy_type, server, port, user, password, group_name, fronts, domains, exact, cidrs):
    lines = [
        f"name: {group_name}",
        "desc: Hardened chained static residential ISP override",
        "ipv6: false",
        "proxies:",
    ]
    chain_names = []
    for f in fronts:
        cname = f"🔗 静态链路 · {f}"
        chain_names.append(cname)
        lines.extend([
            f'  - name: "{cname}"',
            f"    type: {proxy_type}",
            f'    server: "{server}"',
            f"    port: {port}",
        ])
        if user:
            lines.append(f'    username: "{user}"')
        if password:
            lines.append(f'    password: "{password}"')
        lines.append(f'    dialer-proxy: "{f}"')
    lines.extend([
        "proxy-groups:",
        f'  - name: "{group_name}"',
        "    type: select",
        "    proxies:",
    ])
    for cname in chain_names:
        lines.append(f'      - "{cname}"')
    lines.extend([
        "dns:",
        "  enable: true",
        "  ipv6: false",
        "  respect-rules: true",
        "  enhanced-mode: fake-ip",
        "  default-nameserver:",
        "    - 223.5.5.5",
        "    - 119.29.29.29",
        "  proxy-server-nameserver:",
        "    - https://doh.pub/dns-query",
        "    - https://dns.alidns.com/dns-query",
        "  nameserver:",
        "    - https://dns.google/dns-query",
        "    - https://cloudflare-dns.com/dns-query",
        "  nameserver-policy:",
        '    "geosite:cn": "https://doh.pub/dns-query"',
    ])
    for d in domains:
        lines.append(f'    "+.{d}": ["https://1.1.1.1/dns-query#{group_name}", "https://8.8.8.8/dns-query#{group_name}"]')
    for d in exact:
        lines.append(f'    "{d}": ["https://1.1.1.1/dns-query#{group_name}", "https://8.8.8.8/dns-query#{group_name}"]')
    lines.extend([
        "  direct-nameserver: []",
        "  fallback: []",
        "rules:",
        "  - DOMAIN-KEYWORD,stun,REJECT",
        "  - DST-PORT,3478,REJECT",
        "  - DST-PORT,5349,REJECT",
        "  - DST-PORT,19302-19309,REJECT",
    ])
    for d in domains:
        lines.append(f"  - AND,((NETWORK,UDP),(DOMAIN-SUFFIX,{d})),REJECT")
        lines.append(f"  - DOMAIN-SUFFIX,{d},{group_name}")
    for d in exact:
        lines.append(f"  - AND,((NETWORK,UDP),(DOMAIN,{d})),REJECT")
        lines.append(f"  - DOMAIN,{d},{group_name}")
    for c in cidrs:
        lines.append(f"  - AND,((NETWORK,UDP),(IP-CIDR,{c},no-resolve)),REJECT")
        lines.append(f"  - IP-CIDR,{c},{group_name},no-resolve")
    return "\n".join(lines) + "\n"


def render_shadowrocket_guide(proxy_type, server, port, user, password, node_remark, domains, exact, cidrs):
    sr_type = "Socks5" if proxy_type == "socks5" else "HTTP"
    lines = [
        "=== Shadowrocket (iOS) Node Configuration ===",
        f"Type     : {sr_type}",
        f"Address  : {server}",
        f"Port     : {port}",
        f"User     : {user or '(none)'}",
        f"Password : {password or '(none)'}",
        f"Remarks  : {node_remark}",
        "Proxy Chain (代理通过): Select a stable airport node in Shadowrocket",
        "",
        "=== Prepend Under [Rule] in Shadowrocket Active .conf ===",
        "DOMAIN-KEYWORD,stun,REJECT",
        "DEST-PORT,3478,REJECT",
        "DEST-PORT,5349,REJECT",
        "DEST-PORT,19302-19309,REJECT",
    ]
    for d in domains:
        lines.append(f"DOMAIN-SUFFIX,{d},{node_remark}")
    for d in exact:
        lines.append(f"DOMAIN,{d},{node_remark}")
    for c in cidrs:
        lines.append(f"IP-CIDR,{c},{node_remark},no-resolve")
    return "\n".join(lines) + "\n"


def quit_and_reopen_mac_app(app_name, action_fn):
    was_running = subprocess.run(["pgrep", "-x", app_name], capture_output=True).returncode == 0
    if was_running:
        subprocess.run(["osascript", "-e", f'quit app "{app_name}"'], capture_output=True)
        for _ in range(15):
            if subprocess.run(["pgrep", "-x", app_name], capture_output=True).returncode != 0:
                break
            time.sleep(0.3)
    result = action_fn()
    if was_running:
        subprocess.run(["open", "-a", app_name], capture_output=True)
    return result, was_running


def install_flclash(js_code, label, reload_app=False):
    cdir = get_client_dir("flclash")
    db_path = cdir / "database.sqlite"
    scripts_dir = cdir / "scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    now_sec = int(time.time())

    def do_install():
        if not db_path.exists():
            out = scripts_dir / f"{label}.js"
            out.write_text(js_code, encoding="utf-8")
            return f"Wrote {out} (database.sqlite not found; bind manually in FlClash UI)."

        backup_file(db_path)
        con = sqlite3.connect(str(db_path))
        try:
            cur = con.execute("SELECT id, overwrite_type, script_id FROM profiles ORDER BY last_update_date DESC LIMIT 1")
            prof = cur.fetchone()
            script_id = None
            if prof and prof[2]:
                script_id = prof[2]
            else:
                cur_s = con.execute("SELECT id FROM scripts WHERE label = ? ORDER BY last_update_time DESC LIMIT 1", (label,))
                row_s = cur_s.fetchone()
                if row_s:
                    script_id = row_s[0]
                else:
                    script_id = int(time.time() * 1000)
                    con.execute(
                        "INSERT INTO scripts (id, label, last_update_time) VALUES (?, ?, ?)",
                        (script_id, label, now_sec),
                    )
            con.execute("UPDATE scripts SET last_update_time = ? WHERE id = ?", (now_sec, script_id))
            if prof and (prof[1] != "script" or prof[2] != script_id):
                con.execute(
                    "UPDATE profiles SET overwrite_type = 'script', script_id = ? WHERE id = ?",
                    (script_id, prof[0]),
                )
            con.commit()
        finally:
            con.close()

        script_path = scripts_dir / f"{script_id}.js"
        bak = backup_file(script_path)
        script_path.write_text(js_code, encoding="utf-8")
        msg = f"Installed & bound FlClash script '{label}' -> {script_path}"
        if bak:
            msg += f" (backup: {bak.name})"
        msg += "\nIMPORTANT: Turn OFF FlClash GUI '工具/设置 -> DNS -> 覆写 DNS' so script-managed DNS takes effect."
        return msg

    if reload_app:
        msg, restarted = quit_and_reopen_mac_app("FlClash", do_install)
        return msg + ("\nFlClash restarted to apply." if restarted else "\nOpen FlClash to apply.")
    return do_install() + "\nRestart/reload FlClash to apply."


def install_clash_verge(js_code, reload_app=False):
    cdir = get_client_dir("clash-verge")
    script_path = cdir / "profiles/Script.js"
    script_path.parent.mkdir(parents=True, exist_ok=True)

    def do_install():
        bak = backup_file(script_path)
        script_path.write_text(js_code, encoding="utf-8")
        msg = f"Installed Clash Verge global script -> {script_path}"
        if bak:
            msg += f" (backup: {bak.name})"
        return msg

    if reload_app:
        msg, restarted = quit_and_reopen_mac_app("Clash Verge", do_install)
        return msg + (" | Clash Verge restarted to apply." if restarted else " | Reload subscription in Clash Verge.")
    return do_install() + " | Reload subscription in Clash Verge to apply."


def install_mihomo_party(js_code, label):
    cdir = get_client_dir("mihomo-party")
    override_dir = cdir / "override"
    override_dir.mkdir(parents=True, exist_ok=True)
    script_path = override_dir / f"static-isp-{label}.js"
    bak = backup_file(script_path)
    script_path.write_text(js_code, encoding="utf-8")
    msg = f"Wrote Mihomo Party override script -> {script_path}"
    if bak:
        msg += f" (backup: {bak.name})"
    return msg + " | Enable this override on your profile in Mihomo Party."


def main():
    parser = argparse.ArgumentParser(description="Generate and auto-load hardened chained static ISP configs")
    parser.add_argument(
        "--client",
        choices=["auto", "flclash", "clash-verge", "mihomo-party", "surge", "stash", "shadowrocket"],
        default="auto",
    )
    parser.add_argument("--type", choices=["socks5", "http"], required=True)
    parser.add_argument("--server", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--user", default="")
    parser.add_argument("--password", default="")
    parser.add_argument("--preset", choices=sorted(PRESETS.keys()), default="claude")
    parser.add_argument("--group", help="Override static group name")
    parser.add_argument("--fronts", default="US,Proxies,JP", help="Comma-separated front proxy groups/nodes in priority order")
    parser.add_argument("--extra-domains", default="", help="Comma-separated extra DOMAIN-SUFFIX entries")
    parser.add_argument("--extra-cidrs", default="", help="Comma-separated extra IP-CIDR entries (added with no-resolve)")
    parser.add_argument("--extra-processes", default="", help="Comma-separated extra process/package names")
    parser.add_argument("--output", type=pathlib.Path, help="Write generated artifact to explicit path")
    parser.add_argument("--install", action="store_true", help="Auto-install into the detected/selected proxy client")
    parser.add_argument("--reload", action="store_true", help="Gracefully restart desktop client after --install")
    parser.add_argument("--dry-run", action="store_true", help="Print generated output without modifying client files")
    args = parser.parse_args()

    client = detect_client() if args.client == "auto" else args.client
    if not client:
        print("Could not auto-detect a local proxy client. Pass --client explicitly.", file=sys.stderr)
        sys.exit(1)

    preset = PRESETS[args.preset]
    group_name = args.group or preset["group"]
    node_remark = preset["node_remark"]
    fronts = [f.strip() for f in args.fronts.split(",") if f.strip()]

    domains = list(preset["domains"])
    for d in (x.strip() for x in args.extra_domains.split(",") if x.strip()):
        if d not in domains:
            domains.append(d)
    exact = list(preset["exact"])
    cidrs = list(preset.get("cidrs", []))
    for c in (x.strip() for x in args.extra_cidrs.split(",") if x.strip()):
        if c not in cidrs:
            cidrs.append(c)
    processes = list(preset["processes"])
    for p in (x.strip() for x in args.extra_processes.split(",") if x.strip()):
        if p not in processes:
            processes.append(p)

    if client in ("flclash", "clash-verge", "mihomo-party"):
        content = render_mihomo_js(
            args.type, args.server, args.port, args.user, args.password,
            group_name, fronts, domains, exact, processes, cidrs,
        )
        validate_js_syntax(content)
        syntax_note = f"[client={client} | JS syntax verified with node -c]"
    elif client == "surge":
        content = render_surge_module(
            args.type, args.server, args.port, args.user, args.password,
            node_remark, fronts[0] if fronts else "PROXY", domains, exact, processes, cidrs,
        )
        syntax_note = f"[client={client} | Surge .sgmodule generated]"
    elif client == "stash":
        content = render_stash_override(
            args.type, args.server, args.port, args.user, args.password,
            group_name, fronts, domains, exact, cidrs,
        )
        syntax_note = f"[client={client} | Stash .stoverride generated]"
    else:
        content = render_shadowrocket_guide(
            args.type, args.server, args.port, args.user, args.password,
            node_remark, domains, exact, cidrs,
        )
        syntax_note = "[client=shadowrocket | iOS guide generated]"

    if args.dry_run or (not args.install and not args.output):
        print(content)
        print(syntax_note, file=sys.stderr)
        return

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content, encoding="utf-8")
        print(f"Wrote {args.output} {syntax_note}")
        return

    if client == "flclash":
        print(install_flclash(content, label=args.preset, reload_app=args.reload))
    elif client == "clash-verge":
        print(install_clash_verge(content, reload_app=args.reload))
    elif client == "mihomo-party":
        print(install_mihomo_party(content, label=args.preset))
    elif client == "surge":
        out = get_client_dir("surge") / f"{args.preset}-static-isp.sgmodule"
        out.parent.mkdir(parents=True, exist_ok=True)
        backup_file(out)
        out.write_text(content, encoding="utf-8")
        print(f"Installed Surge module -> {out} | Enable it in Surge -> Modules.")
    elif client == "stash":
        out = pathlib.Path.cwd() / f"{args.preset}-static-isp.stoverride"
        out.write_text(content, encoding="utf-8")
        print(f"Wrote Stash override -> {out} | Import into Stash -> Overrides.")
    else:
        print(content)
        print("Shadowrocket runs on iOS and cannot be auto-written from macOS; follow the steps above.", file=sys.stderr)


if __name__ == "__main__":
    main()
