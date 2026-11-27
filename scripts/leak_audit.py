#!/usr/bin/env python3
"""Audit macOS proxy environment for DNS leaks, WebRTC/UDP STUN leaks, and client config root causes."""

import argparse
import json
import os
import pathlib
import random
import re
import socket
import struct
import subprocess
import sys

CLIENT_CONFIG_CANDIDATES = [
    ("FlClash", pathlib.Path.home() / "Library/Application Support/com.follow.clash/config.yaml"),
    ("Clash Verge Rev", pathlib.Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"),
    ("Clash Verge (legacy)", pathlib.Path.home() / "Library/Application Support/io.github.zzzgydi.clash-verge/clash-verge.yaml"),
    ("Mihomo Party", pathlib.Path.home() / "Library/Application Support/mihomo-party/work/config.yaml"),
]


def run_cmd(cmd, timeout=10):
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, (res.stdout or res.stderr).strip()
    except Exception as e:
        return -1, str(e)


def curl_get(url, ipv6=False, proxy=None, timeout=8):
    cmd = ["curl", "-sS", "--max-time", str(timeout), "-6" if ipv6 else "-4"]
    if proxy:
        cmd += ["-x", proxy]
    cmd.append(url)
    return run_cmd(cmd, timeout=timeout + 2)


def detect_active_client(explicit_config=None):
    if explicit_config:
        return "Custom", explicit_config
    _, procs = run_cmd(["pgrep", "-afil", "-i", "flclash|clash-verge|mihomo|surge"])
    for name, path in CLIENT_CONFIG_CANDIDATES:
        key = name.lower().split()[0]
        if path.exists() and key in procs.lower():
            return name, path
    for name, path in CLIENT_CONFIG_CANDIDATES:
        if path.exists():
            return name, path
    return "Unknown", None


def lookup_ip_info(ip):
    rc, out = curl_get(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,isp,as", timeout=6)
    if rc == 0:
        try:
            d = json.loads(out)
            if d.get("status") == "success":
                return f"{d.get('country')} {d.get('regionName', '')} {d.get('city', '')} | {d.get('isp')} ({d.get('as')})".strip()
        except Exception:
            pass
    return "lookup unavailable"


def is_mainland_cn(info_text):
    low = info_text.lower()
    return "china" in low and "hong kong" not in low and "taiwan" not in low and "macao" not in low


def stun_probe(host, port, timeout=3):
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
        if not infos:
            return "NO_DNS", None, None
        af, socktype, proto, _, sa = infos[0]
        s = socket.socket(af, socktype, proto)
        s.settimeout(timeout)
        magic = 0x2112A442
        txid = os.urandom(12)
        s.sendto(struct.pack("!HHI12s", 0x0001, 0, magic, txid), sa)
        data, _ = s.recvfrom(1024)
        s.close()
        pos = 20
        while pos + 4 <= len(data):
            atype, alen = struct.unpack("!HH", data[pos : pos + 4])
            aval = data[pos + 4 : pos + 4 + alen]
            if atype == 0x0020 and alen >= 8 and aval[1] == 1:
                xip = struct.unpack("!I", aval[4:8])[0] ^ magic
                return "MAPPED", sa[0], socket.inet_ntoa(struct.pack("!I", xip))
            if atype == 0x0001 and alen >= 8 and aval[1] == 1:
                return "MAPPED", sa[0], socket.inet_ntoa(aval[4:8])
            pos += 4 + ((alen + 3) & ~3)
        return "NO_ATTR", sa[0], None
    except socket.timeout:
        return "BLOCKED", None, None
    except Exception as e:
        return f"ERR:{e}", None, None


def inspect_clash_config(config_path):
    findings = []
    if not config_path or not config_path.exists():
        return ["No Mihomo/Clash merged config.yaml found to scan"]
    text = config_path.read_text(encoding="utf-8", errors="ignore")

    m_dns = re.search(r"^dns:\s*\n((?:  .*\n?)*)", text, re.M)
    if m_dns:
        dns_block = m_dns.group(1)
        if "respect-rules: false" in dns_block:
            findings.append("WARN: dns.respect-rules is false")
        m_ns = re.search(r"^  nameserver:\s*\n((?:    - .*\n?)*)", dns_block, re.M)
        if m_ns:
            ns_lines = re.findall(r'    - "?([^"\n]+)"?', m_ns.group(1))
            if ns_lines and all(any(k in ns.lower() for k in ("223.5.5.5", "119.29.29.29", "alidns", "dns.pub", "doh.pub", "114.114")) for ns in ns_lines):
                findings.append(f"LEAK_CAUSE: dns.nameserver contains only CN DNS ({', '.join(ns_lines)})")
        m_fb = re.search(r"^\s+fallback:\s*\n((?:    - .*\n?)*)", dns_block, re.M)
        if m_fb:
            findings.append("INFO: dns.fallback is non-empty (hardened setups prefer fallback: [] with explicit nameserver-policy)")
        if re.search(r"stun\.\*", dns_block):
            findings.append("WARN: dns.fake-ip-filter excludes stun.* domains")
        if "#" not in dns_block and "静态出口" in text:
            findings.append("WARN: static proxy group exists but dns.nameserver-policy has no #<group> DoH bindings (check if FlClash GUI '覆写 DNS' is still ON)")

    if re.search(r'^\s*-\s*"?GEOIP,CN,DIRECT"?\s*$', text, re.M):
        findings.append("WARN: rules contain GEOIP,CN,DIRECT without no-resolve (triggers real DNS lookup)")

    missing_stun_ports = [p for p in ("DST-PORT,3478,REJECT", "DST-PORT,5349,REJECT", "DST-PORT,19302-19309,REJECT") if p not in text]
    if missing_stun_ports:
        findings.append(f"INFO: missing full STUN port reject rules: {', '.join(missing_stun_ports)}")

    return findings or ["OK: No DNS/STUN/GEOIP misconfigurations detected in config"]


def main():
    parser = argparse.ArgumentParser(description="Audit macOS proxy DNS and WebRTC/STUN leaks")
    parser.add_argument("--config", type=pathlib.Path, help="Explicit path to proxy client config.yaml")
    parser.add_argument("--skip-bashws", action="store_true", help="Skip bash.ws multi-request DNS test")
    args = parser.parse_args()

    client_name, config_path = detect_active_client(args.config)

    print("=== 1. PROXY CLIENT, SYSTEM PROXY & TUN ===")
    print(f"  Detected client: {client_name} ({config_path or 'no config found'})")
    _, proxy_out = run_cmd(["scutil", "--proxy"])
    http_on = "HTTPEnable : 1" in proxy_out
    port_m = re.search(r"HTTPPort : (\d+)", proxy_out)
    print(f"  System HTTP Proxy: {'ON (port ' + port_m.group(1) + ')' if http_on and port_m else 'OFF'}")
    _, routes = run_cmd(["netstat", "-rn", "-f", "inet"])
    tun_ifs = sorted(set(re.findall(r"\b(utun\d+)\b", routes)))
    has_fakeip_route = "198.18." in routes
    print(f"  TUN interfaces: {', '.join(tun_ifs) if tun_ifs else 'none'} (198.18 fake-ip route: {'YES' if has_fakeip_route else 'NO'})")

    print("\n=== 2. EXIT IP & SPLIT CHECK ===")
    rc_over, over_out = curl_get("http://ip-api.com/json?fields=status,country,city,isp,query")
    overseas_ip = None
    if rc_over == 0:
        try:
            d = json.loads(over_out)
            overseas_ip = d.get("query")
            print(f"  Overseas IPv4: {overseas_ip} ({d.get('country')} {d.get('city')} | {d.get('isp')})")
        except Exception:
            print(f"  Overseas IPv4: {over_out[:120]}")
    else:
        print(f"  Overseas IPv4: ERR ({over_out})")

    _, cn_out = curl_get("https://myip.ipip.net")
    print(f"  CN Split IPv4: {cn_out}")

    rc6, v6_out = curl_get("https://api6.ipify.org?format=json", ipv6=True, timeout=5)
    print(f"  Overseas IPv6: {'BLOCKED/DISABLED' if rc6 != 0 else 'ACTIVE -> ' + v6_out}")

    print("\n=== 3. DNS LEAK CHECK ===")
    try:
        g_ips = sorted(set(i[4][0] for i in socket.getaddrinfo("google.com", 443)))
        print(f"  Local resolve google.com: {g_ips} ({'Fake-IP' if any(ip.startswith('198.18.') for ip in g_ips) else 'Real IP'})")
    except Exception as e:
        print(f"  Local resolve google.com: ERR ({e})")

    dig_cn_leak = False
    for label, cmd in [
        ("dig @8.8.8.8 o-o.myaddr.l.google.com", ["dig", "+short", "+time=4", "TXT", "o-o.myaddr.l.google.com", "@8.8.8.8"]),
        ("dig whoami.ds.akahelp.net", ["dig", "+short", "+time=4", "TXT", "whoami.ds.akahelp.net"]),
    ]:
        _, out = run_cmd(cmd, timeout=6)
        clean = out.replace("\n", " | ")
        print(f"  {label}: {clean}")
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", clean)
        for ip in ips[:1]:
            info = lookup_ip_info(ip)
            print(f"    -> {ip}: {info}")
            if is_mainland_cn(info):
                dig_cn_leak = True

    bashws_cn = []
    bashws_other = []
    if not args.skip_bashws:
        tid = str(random.randint(1000000, 9999999))
        for i in range(1, 6):
            curl_get(f"https://{i}.{tid}.bash.ws", timeout=5)
        rc_b, b_out = curl_get(f"https://bash.ws/dnsleak/test/{tid}?json", timeout=8)
        if rc_b == 0:
            try:
                rows = json.loads(b_out)
                for row in rows:
                    if row.get("type") != "dns":
                        continue
                    country = (row.get("country") or "").lower()
                    entry = f"{row.get('ip')} ({row.get('country_name')} / {row.get('asn')})"
                    if country == "cn":
                        bashws_cn.append(entry)
                    else:
                        bashws_other.append(entry)
                print(f"  bash.ws DNS servers: {len(bashws_other)} overseas, {len(bashws_cn)} mainland China")
                for e in bashws_cn[:5]:
                    print(f"    [CN LEAK] {e}")
            except Exception as e:
                print(f"  bash.ws parse error: {e}")
        else:
            print(f"  bash.ws failed: {b_out}")

    dns_status = "LEAK" if (dig_cn_leak or bashws_cn) else "PASS"
    print(f"  ==> DNS VERDICT: {dns_status}")

    print("\n=== 4. WEBRTC / UDP STUN CHECK ===")
    stun_leak = False
    for host, port in [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478)]:
        state, target, mapped_ip = stun_probe(host, port)
        if state == "MAPPED" and mapped_ip:
            info = lookup_ip_info(mapped_ip)
            is_cn = is_mainland_cn(info)
            is_mismatch = overseas_ip and mapped_ip != overseas_ip
            flag = "LEAK" if (is_cn or is_mismatch) else "OK"
            if is_cn:
                stun_leak = True
            print(f"  [{flag}] {host}:{port} (target={target}) -> {mapped_ip} ({info})")
        else:
            print(f"  [PASS/{state}] {host}:{port}")

    print(f"  ==> WEBRTC/STUN VERDICT: {'LEAK' if stun_leak else 'PASS (blocked or proxied)'}")

    print("\n=== 5. CLIENT CONFIG ROOT-CAUSE SCAN ===")
    for item in inspect_clash_config(config_path):
        print(f"  - {item}")

    sys.exit(1 if (dns_status == "LEAK" or stun_leak) else 0)


if __name__ == "__main__":
    main()
