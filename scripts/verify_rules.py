#!/usr/bin/env python3
"""Verify active proxy client rule precedence, STUN/no-resolve guards, DNS policy binding, and live exit."""

import argparse
import os
import pathlib
import re
import socket
import struct
import subprocess
import sys

CLIENT_CONFIGS = {
    "flclash": [pathlib.Path.home() / "Library/Application Support/com.follow.clash/config.yaml"],
    "clash-verge": [
        pathlib.Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
        pathlib.Path.home() / "Library/Application Support/io.github.zzzgydi.clash-verge/clash-verge.yaml",
    ],
    "mihomo-party": [pathlib.Path.home() / "Library/Application Support/mihomo-party/work/config.yaml"],
}

PRESET_VERIFY = {
    "claude": {
        "group": "🔒 Claude 静态出口",
        "domains": [
            "anthropic.com",
            "clau.de",
            "claude.ai",
            "claude.com",
            "claude.dev",
            "claude.app",
            "claudemcpclient.com",
            "claudemcpcontent.com",
            "claudeusercontent.com",
            "servd-anthropic-website.b-cdn.net",
            "sentry.io",
            "us.sentry.io",
            "statsigapi.net",
            "siftscience.com",
            "net.coffee",
            "challenges.cloudflare.com",
            "cdn.anthropic.com",
            "mcp.anthropic.com",
            "console.anthropic.com",
            "workbench.anthropic.com",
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
        "dns_policy_keys": [
            "+.claude.ai",
            "+.claude.com",
            "+.claude.dev",
            "+.claude.app",
            "+.clau.de",
            "+.anthropic.com",
            "+.claudeusercontent.com",
            "+.claudemcpclient.com",
            "+.claudemcpcontent.com",
            "+.sentry.io",
            "+.statsigapi.net",
            "+.siftscience.com",
            "+.net.coffee",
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
        "guard_rules": [
            "DOMAIN-KEYWORD,stun,REJECT",
            "DST-PORT,3478,REJECT",
            "DST-PORT,5349,REJECT",
            "DST-PORT,19302-19309,REJECT",
            "AND,((NETWORK,UDP),(PROCESS-NAME,Claude)),REJECT",
        ],
    },
    "openai": {
        "group": "🔒 OpenAI 静态出口",
        "domains": ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"],
        "cidrs": [],
        "dns_policy_keys": ["+.openai.com", "+.chatgpt.com", "+.oaistatic.com", "+.oaiusercontent.com"],
        "guard_rules": [
            "DOMAIN-KEYWORD,stun,REJECT",
            "DST-PORT,3478,REJECT",
            "DST-PORT,5349,REJECT",
            "DST-PORT,19302-19309,REJECT",
        ],
    },
}


def resolve_config(client, explicit_path):
    if explicit_path:
        return client, explicit_path
    order = ["flclash", "clash-verge", "mihomo-party"] if client == "auto" else [client]
    for c in order:
        for p in CLIENT_CONFIGS.get(c, []):
            if p.exists():
                return c, p
    return client, None


def parse_rules(config_text):
    m = re.search(r"^rules:\s*\n((?:  - .*\n?)*)", config_text, re.M)
    if not m:
        return []
    out = []
    for line in m.group(1).splitlines():
        r = line.strip()
        if r.startswith("- "):
            r = r[2:].strip()
        out.append(r.strip('"').strip("'"))
    return out


def match_tcp_domain(domain, rules):
    for idx, r in enumerate(rules, 1):
        if r.startswith("AND,"):
            continue
        parts = [x.strip() for x in r.split(",")]
        if len(parts) < 3:
            continue
        rtype, val, target = parts[0], parts[1], parts[2]
        if rtype == "DOMAIN" and domain == val:
            return idx, r, target
        if rtype == "DOMAIN-SUFFIX" and (domain == val or domain.endswith("." + val)):
            return idx, r, target
        if rtype == "DOMAIN-KEYWORD" and val in domain:
            return idx, r, target
    return None, None, None


def check_dns_hardening(config_text, group, expected_keys):
    m_dns = re.search(r"^dns:\s*\n((?:  .*\n?)*)", config_text, re.M)
    if not m_dns:
        return False, ["[FAIL] No dns: block found in active config"]
    dns_block = m_dns.group(1)
    msgs = []
    ok_all = True

    for label, cond in [
        ("config ipv6: false", re.search(r"^ipv6:\s*false\b", config_text, re.M) is not None),
        ("dns.ipv6: false", re.search(r"^\s+ipv6:\s*false\b", dns_block, re.M) is not None),
        ("dns.respect-rules: true", re.search(r"^\s+respect-rules:\s*true\b", dns_block, re.M) is not None),
        ("dns.fallback empty", re.search(r"^\s+fallback:\s*(\[\]|null)\s*$", dns_block, re.M) is not None),
        ("dns.direct-nameserver empty", re.search(r"^\s+direct-nameserver:\s*(\[\]|null)\s*$", dns_block, re.M) is not None),
    ]:
        if not cond:
            ok_all = False
        msgs.append(f"  [{'OK' if cond else 'WARN'}] {label}")

    # Extract nameserver-policy block
    m_pol = re.search(r"^  nameserver-policy:\s*\n((?:    .*\n?)*)", dns_block, re.M)
    pol_text = m_pol.group(1) if m_pol else ""
    missing_keys = []
    for key in expected_keys:
        # Match YAML key (quoted or unquoted) followed by target #group DoH binding
        escaped = re.escape(key)
        pat = rf'^\s+"?{escaped}"?:\s*[\s\S]*?#{re.escape(group)}'
        # Check line-local or next few lines
        m_key = re.search(rf'^\s+"?{escaped}"?:(.*)$', pol_text, re.M)
        bound = False
        if m_key:
            tail = pol_text[m_key.start() : m_key.start() + 300]
            # Stop before next 4-space key
            next_key = re.search(r"\n    [^\s-]", tail[4:])
            snippet = tail[: next_key.start() + 4] if next_key else tail
            bound = f"#{group}" in snippet
        if not bound:
            missing_keys.append(key)

    if missing_keys:
        ok_all = False
        msgs.append(f"  [FAIL] {len(missing_keys)}/{len(expected_keys)} target domains missing #{group} DoH binding: {', '.join(missing_keys[:5])}")
        msgs.append("         Hint: Make sure FlClash GUI '工具/设置 -> DNS -> 覆写 DNS' is turned OFF so script DNS takes effect.")
    else:
        msgs.append(f"  [OK] All {len(expected_keys)}/{len(expected_keys)} target domains bound to #{group} DoH in dns.nameserver-policy")

    return ok_all, msgs


def main():
    parser = argparse.ArgumentParser(description="Verify proxy client rule precedence, DNS hardening, and live static exit")
    parser.add_argument("--client", choices=["auto", "flclash", "clash-verge", "mihomo-party"], default="auto")
    parser.add_argument("--config", type=pathlib.Path, help="Explicit path to merged config.yaml")
    parser.add_argument("--preset", choices=sorted(PRESET_VERIFY.keys()), default="claude")
    parser.add_argument("--group", help="Expected static group name")
    parser.add_argument("--extra-domains", default="", help="Comma-separated extra domains to check")
    parser.add_argument("--expected-ip", help="Expected static ISP IP address for live check")
    parser.add_argument("--skip-live", action="store_true", help="Only inspect config without network requests")
    args = parser.parse_args()

    resolved_client, config_path = resolve_config(args.client, args.config)
    if not config_path or not config_path.exists():
        print(f"Active config not found for client={args.client}. Pass --config explicitly.", file=sys.stderr)
        sys.exit(1)

    text = config_path.read_text(encoding="utf-8", errors="ignore")
    rules = parse_rules(text)
    spec = PRESET_VERIFY[args.preset]
    group = args.group or spec["group"]
    domains = list(spec["domains"]) + [d.strip() for d in args.extra_domains.split(",") if d.strip()]

    print(f"=== 1. RULE PRECEDENCE CHECK ({resolved_client}: {config_path}, {len(rules)} rules) ===")
    failed = False
    for d in domains:
        idx, rule, target = match_tcp_domain(d, rules)
        ok = target == group
        if not ok:
            failed = True
        print(f"  [{'OK' if ok else 'FAIL'}] {d:35s} -> #{idx or '-'} {rule or 'NO_MATCH'}")

    print("\n=== 2. STUN / UDP / NO-RESOLVE GUARDS ===")
    guard_rules = list(spec["guard_rules"])
    for c in spec.get("cidrs", []):
        guard_rules.append(f"AND,((NETWORK,UDP),(IP-CIDR,{c},no-resolve)),REJECT")
        guard_rules.append(f"IP-CIDR,{c},{group},no-resolve")
    for gr in guard_rules:
        present = gr in rules
        if not present:
            failed = True
        print(f"  [{'OK' if present else 'MISSING'}] {gr}")
    bare_geoip = [r for r in rules if re.match(r"^\s*GEOIP\s*,\s*CN\s*,\s*DIRECT\s*$", r, re.I)]
    if bare_geoip:
        failed = True
        print(f"  [FAIL] Found {len(bare_geoip)} bare GEOIP,CN,DIRECT rule(s) without no-resolve")
    else:
        print("  [OK] Zero bare GEOIP,CN,DIRECT rules (no-resolve enforced)")

    print("\n=== 3. SCRIPT-MANAGED DNS & SAME-EXIT DOH CHECK ===")
    dns_ok, dns_msgs = check_dns_hardening(text, group, spec["dns_policy_keys"])
    for m in dns_msgs:
        print(m)
    if not dns_ok:
        failed = True

    if not args.skip_live:
        print("\n=== 4. LIVE EXIT & STUN VERIFICATION ===")
        res = subprocess.run(
            ["curl", "-sS", "--max-time", "8", "-4", "https://ip.net.coffee/cdn-cgi/trace"],
            capture_output=True, text=True,
        )
        ip_m = re.search(r"^ip=(.+)$", res.stdout, re.M)
        loc_m = re.search(r"^loc=(.+)$", res.stdout, re.M)
        if res.returncode == 0 and ip_m:
            live_ip = ip_m.group(1).strip()
            live_loc = loc_m.group(1).strip() if loc_m else "?"
            if args.expected_ip:
                match = live_ip == args.expected_ip
                if not match:
                    failed = True
                print(f"  [{'OK' if match else 'MISMATCH'}] ip.net.coffee exit: {live_ip} ({live_loc}), expected {args.expected_ip}")
            else:
                print(f"  [OK] ip.net.coffee exit: {live_ip} ({live_loc})")
        else:
            failed = True
            print(f"  [FAIL] ip.net.coffee unreachable: {(res.stderr or res.stdout).strip()}")
            print("         Hint: Test latency inside the static group and pick a green front link.")

        try:
            infos = socket.getaddrinfo("stun.l.google.com", 19302, socket.AF_INET, socket.SOCK_DGRAM)
            s = socket.socket(*infos[0][:3])
            s.settimeout(2)
            s.sendto(struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, os.urandom(12)), infos[0][4])
            data, _ = s.recvfrom(1024)
            s.close()
            failed = True
            print(f"  [LEAK] STUN UDP received {len(data)} bytes")
        except Exception as e:
            print(f"  [OK] STUN UDP blocked ({e})")

    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
