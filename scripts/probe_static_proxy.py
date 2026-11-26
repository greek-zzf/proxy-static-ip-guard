#!/usr/bin/env python3
"""Probe a static residential ISP proxy across HTTP (plain + HTTPS CONNECT) and SOCKS5."""

import argparse
import json
import subprocess
import sys


def parse_proxy_spec(spec):
    parts = spec.strip().split(":")
    if len(parts) == 4:
        return parts[0], int(parts[1]), parts[2], parts[3]
    if len(parts) == 2:
        return parts[0], int(parts[1]), None, None
    raise ValueError("Proxy spec must be HOST:PORT:USER:PASS or HOST:PORT")


def build_proxy_url(proto, host, port, user, password):
    auth = f"{user}:{password}@" if user is not None and password is not None else ""
    return f"{proto}://{auth}{host}:{port}"


def run_curl(proxy_url, url, timeout=8, write_code=False):
    cmd = ["curl", "-sS", "--max-time", str(timeout), "-4", "-x", proxy_url]
    if write_code:
        cmd += ["-o", "/dev/null", "-w", "HTTP %{http_code} (%{time_total}s)"]
    cmd.append(url)
    res = subprocess.run(cmd, capture_output=True, text=True)
    return res.returncode, (res.stdout or res.stderr).strip()


def probe_one(proto, host, port, user, password, timeout=8):
    purl = build_proxy_url(proto, host, port, user, password)
    print(f"\n--- Testing {proto}://{host}:{port} ---")

    rc_http, out_http = run_curl(purl, "http://ip-api.com/json?fields=status,country,regionName,city,isp,as,query", timeout=timeout)
    if rc_http == 0:
        try:
            d = json.loads(out_http)
            print(f"  Plain HTTP : OK -> {d.get('query')} ({d.get('country')} {d.get('regionName')} {d.get('city')} | {d.get('isp')} / {d.get('as')})")
        except Exception:
            print(f"  Plain HTTP : OK -> {out_http[:120]}")
    else:
        print(f"  Plain HTTP : FAIL ({out_http})")

    rc_trace, out_trace = run_curl(purl, "https://ip.net.coffee/cdn-cgi/trace", timeout=timeout)
    https_ok = False
    if rc_trace == 0 and "ip=" in out_trace:
        summary = " | ".join(l for l in out_trace.splitlines() if l.startswith(("ip=", "loc=", "colo=")))
        print(f"  HTTPS Trace: OK -> {summary}")
        https_ok = True
    else:
        print(f"  HTTPS Trace: FAIL ({out_trace})")

    if https_ok:
        for label, url in [("claude.ai", "https://claude.ai/"), ("api.anthropic.com", "https://api.anthropic.com/")]:
            rc_t, out_t = run_curl(purl, url, timeout=timeout, write_code=True)
            status = "OK" if rc_t == 0 and not out_t.startswith("HTTP 000") else "FAIL"
            print(f"  {label:18s}: {status} -> {out_t}")

    return https_ok


def main():
    parser = argparse.ArgumentParser(description="Probe static ISP proxy protocol (HTTP CONNECT vs SOCKS5)")
    parser.add_argument("--proxy", required=True, help="HOST:PORT:USER:PASS or HOST:PORT")
    parser.add_argument("--check-next-port", action="store_true", help="Also probe port+1 with socks5h (common 12323->12324 pattern)")
    parser.add_argument("--timeout", type=int, default=8)
    args = parser.parse_args()

    host, port, user, password = parse_proxy_spec(args.proxy)
    passed = []

    for proto in ("http", "socks5h"):
        if probe_one(proto, host, port, user, password, timeout=args.timeout):
            passed.append(("socks5" if proto == "socks5h" else "http", port))

    if args.check_next_port and ("socks5", port) not in passed:
        if probe_one("socks5h", host, port + 1, user, password, timeout=args.timeout):
            passed.append(("socks5", port + 1))

    print("\n=== RECOMMENDATION ===")
    if not passed:
        print("  NONE PASSED HTTPS tunnel. Check credentials, front proxy reachability, or vendor port mapping.")
        sys.exit(1)

    # Prefer socks5 over http
    passed.sort(key=lambda x: 0 if x[0] == "socks5" else 1)
    best_type, best_port = passed[0]
    print(f"  Recommended: type={best_type}, server={host}, port={best_port}")
    if ("http", port) not in passed and best_port == port + 1:
        print(f"  Note: HTTP CONNECT on {port} failed/aborted, but SOCKS5 on {best_port} passed cleanly.")


if __name__ == "__main__":
    main()
