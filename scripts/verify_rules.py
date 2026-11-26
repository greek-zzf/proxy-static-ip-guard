#!/usr/bin/env python3
"""Verify active proxy client rule precedence and run end-to-end exit/STUN checks."""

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
            "claudemcpclient.com",
            "claudemcpcontent.com",
            "claudeusercontent.com",
            "servd-anthropic-website.b-cdn.net",
            "sentry.io",
            "statsigapi.net",
            "cdn.anthropic.com",
            "mcp.anthropic.com",
            "console.anthropic.com",
            "workbench.anthropic.com",
            "anthropic.auth0.com",
            "anthropic-com.ghost.io",
            "anthropic.com.cdn.cloudflare.net",
        ],
        "udp_rules": [
            "DOMAIN-KEYWORD,stun,REJECT",
            "AND,((NETWORK,UDP),(PROCESS-NAME,Claude)),REJECT",
        ],
    },
    "openai": {
        "group": "🔒 OpenAI 静态出口",
        "domains": ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"],
        "udp_rules": ["DOMAIN-KEYWORD,stun,REJECT"],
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


def main():
    parser = argparse.ArgumentParser(description="Verify proxy client rule precedence and live static exit")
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

    print("\n=== 2. UDP / STUN BLOCK RULES ===")
    for ur in spec["udp_rules"]:
        present = ur in rules
        if not present:
            failed = True
        print(f"  [{'OK' if present else 'MISSING'}] {ur}")

    if not args.skip_live:
        print("\n=== 3. LIVE EXIT & STUN VERIFICATION ===")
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
