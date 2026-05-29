#!/usr/bin/env python3
"""
Log Analyzer v2 — Web server log parser and threat detector
Features: Apache/Nginx combined format, GeoIP via ip-api,
          brute-force detection, timeline chart, HTML report export,
          real-time tail mode
"""

import re, sys, argparse, json, time
from pathlib import Path
from datetime import datetime, timedelta
from collections import Counter, defaultdict

try:
    import requests
    GEO = True
except ImportError:
    GEO = False

COMBINED_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?:.+"(?P<ua>[^"]*)")?'
)
GENERIC_RE = re.compile(r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})')

SUSPICIOUS = [
    "/etc/passwd","../","..\\","/.env","/.git/","/wp-admin",
    "/phpmyadmin","/admin","eval(","<script","union+select",
    "SELECT+","DROP+TABLE","UNION+ALL","base64_decode","cmd=",
    "/shell","/.bash_history","/wp-config",
]


# ── Parser ─────────────────────────────────────────────────────────────────────
def parse_line(line):
    m = COMBINED_RE.match(line)
    if m:
        sz = m.group("size")
        return {
            "ip":     m.group("ip"),
            "time":   m.group("time"),
            "method": m.group("method"),
            "path":   m.group("path"),
            "status": int(m.group("status")),
            "size":   int(sz) if sz.isdigit() else 0,
            "ua":     m.group("ua") or "",
            "raw":    line.strip(),
        }
    m = GENERIC_RE.search(line)
    if m:
        return {"ip":m.group("ip"),"time":"","method":"","path":"",
                "status":0,"size":0,"ua":"","raw":line.strip()}
    return None


def read_log(path: Path):
    with open(path, "r", errors="replace") as f:
        for line in f:
            e = parse_line(line)
            if e: yield e


# ── GeoIP ──────────────────────────────────────────────────────────────────────
_geo_cache = {}

def geoip(ip):
    if ip in _geo_cache:
        return _geo_cache[ip]
    if not GEO or ip.startswith(("127.","192.168.","10.")):
        r = {"country":"Local","city":"—"}
    else:
        try:
            d = requests.get(f"http://ip-api.com/json/{ip}?fields=country,city,isp",
                             timeout=3).json()
            r = {"country": d.get("country","?"),
                 "city":    d.get("city","?"),
                 "isp":     d.get("isp","?")}
        except Exception:
            r = {"country":"?","city":"?","isp":"?"}
    _geo_cache[ip] = r
    return r


# ── Analysis ───────────────────────────────────────────────────────────────────
def is_suspicious(e):
    target = (e.get("path","") + e.get("raw","")).lower()
    return any(s.lower() in target for s in SUSPICIOUS)


def detect_bruteforce(entries, window_sec=60, threshold=10):
    """Find IPs with many 401/403 errors within a time window."""
    # Parse timestamps
    fmt = "%d/%b/%Y:%H:%M:%S %z"
    failures = defaultdict(list)
    for e in entries:
        if e["status"] in (401, 403) and e["time"]:
            try:
                t = datetime.strptime(e["time"], fmt)
                failures[e["ip"]].append(t)
            except Exception:
                pass
    suspects = {}
    for ip, times in failures.items():
        times.sort()
        for i, t in enumerate(times):
            window = [x for x in times if t <= x <= t + timedelta(seconds=window_sec)]
            if len(window) >= threshold:
                suspects[ip] = len(window)
                break
    return suspects


def build_timeline(entries, buckets=24):
    """Count requests per hour-of-day bucket."""
    fmt = "%d/%b/%Y:%H:%M:%S %z"
    hours = Counter()
    for e in entries:
        if e["time"]:
            try:
                t = datetime.strptime(e["time"], fmt)
                hours[t.hour] += 1
            except Exception:
                pass
    return hours


def analyze(entries):
    total = len(entries)
    if not total: return {}
    ips     = Counter(e["ip"] for e in entries)
    status  = Counter(e["status"] for e in entries if e["status"])
    methods = Counter(e["method"] for e in entries if e["method"])
    paths   = Counter(e["path"] for e in entries if e["path"])
    uas     = Counter(e["ua"] for e in entries if e["ua"])
    e4xx    = sum(v for k,v in status.items() if 400 <= k < 500)
    e5xx    = sum(v for k,v in status.items() if k >= 500)
    total_b = sum(e["size"] for e in entries)
    sus     = [e for e in entries if is_suspicious(e)]
    sus_ips = Counter(e["ip"] for e in sus)
    brute   = detect_bruteforce(entries)
    tl      = build_timeline(entries)
    return {
        "total": total, "unique_ips": len(ips), "bytes": total_b,
        "status": status, "e4xx": e4xx, "e5xx": e5xx,
        "top_ips": ips.most_common(10), "top_paths": paths.most_common(10),
        "top_methods": methods.most_common(), "top_uas": uas.most_common(5),
        "sus_count": len(sus), "sus_ips": sus_ips.most_common(10),
        "sus_lines": sus[:20], "brute": brute, "timeline": tl,
    }


# ── Report ─────────────────────────────────────────────────────────────────────
def hbytes(n):
    for u in ("B","KB","MB","GB"):
        if n < 1024: return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"

def bar(v, mx, w=28):
    f = int(w * v / mx) if mx else 0
    return "█"*f + "░"*(w-f)

def ascii_timeline(tl, w=40):
    mx = max(tl.values()) if tl else 1
    lines = []
    for h in range(24):
        v   = tl.get(h, 0)
        b   = bar(v, mx, w)
        lines.append(f"  {h:02d}:00  {b}  {v:,}")
    return "\n".join(lines)

def print_report(r, show_sus=False):
    print(f"\n{'═'*62}")
    print(f"  LOG ANALYSIS REPORT — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'═'*62}\n")
    print(f"  Requests    : {r['total']:,}")
    print(f"  Unique IPs  : {r['unique_ips']:,}")
    print(f"  Data        : {hbytes(r['bytes'])}")
    print(f"  4xx Errors  : {r['e4xx']:,} ({r['e4xx']/r['total']*100:.1f}%)")
    print(f"  5xx Errors  : {r['e5xx']:,} ({r['e5xx']/r['total']*100:.1f}%)")
    print(f"  Suspicious  : {r['sus_count']:,}")
    print(f"  Brute-force : {len(r['brute'])} IP(s) flagged")

    print(f"\n  {'─'*58}")
    print(f"  STATUS CODES")
    print(f"  {'─'*58}")
    for st, cnt in sorted(r["status"].items()):
        lbl = {200:"OK",301:"Redirect",302:"Found",400:"Bad Request",
               401:"Unauthorized",403:"Forbidden",404:"Not Found",
               429:"Too Many",500:"Server Error",503:"Unavailable"}.get(st,"")
        print(f"  {st} {lbl:<14} {cnt:>7,}  {bar(cnt, r['total'], 22)}")

    print(f"\n  {'─'*58}")
    print(f"  TOP 10 IPs")
    print(f"  {'─'*58}")
    mx = r["top_ips"][0][1] if r["top_ips"] else 1
    for ip, cnt in r["top_ips"]:
        print(f"  {ip:<20} {cnt:>7,}  {bar(cnt, mx, 20)}")

    print(f"\n  {'─'*58}")
    print(f"  TOP 10 PATHS")
    print(f"  {'─'*58}")
    mx = r["top_paths"][0][1] if r["top_paths"] else 1
    for path, cnt in r["top_paths"]:
        trunc = path[:36]+"…" if len(path)>36 else path
        print(f"  {trunc:<37} {cnt:>6,}  {bar(cnt, mx, 14)}")

    if r["timeline"]:
        print(f"\n  {'─'*58}")
        print(f"  REQUESTS BY HOUR")
        print(f"  {'─'*58}")
        print(ascii_timeline(r["timeline"]))

    if r["brute"]:
        print(f"\n  {'─'*58}")
        print(f"  ⚠  BRUTE-FORCE / SCANNING DETECTED")
        print(f"  {'─'*58}")
        for ip, cnt in sorted(r["brute"].items(), key=lambda x:-x[1]):
            print(f"  {ip:<22}  {cnt} failures in 60s window")

    if r["sus_count"]:
        print(f"\n  {'─'*58}")
        print(f"  ⚠  SUSPICIOUS REQUESTS  ({r['sus_count']})")
        print(f"  {'─'*58}")
        for ip, cnt in r["sus_ips"]:
            print(f"  {ip:<22}  {cnt} request(s)")
        if show_sus:
            for e in r["sus_lines"][:5]:
                print(f"    {e['raw'][:100]}")

    print(f"\n{'═'*62}\n")


def export_html(r, path):
    """Generate a simple standalone HTML report."""
    rows = ""
    for ip, cnt in r["top_ips"]:
        rows += f"<tr><td>{ip}</td><td>{cnt:,}</td></tr>"
    html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Log Report</title>
<style>body{{font-family:sans-serif;background:#0f1117;color:#e2e8f0;padding:32px}}
h1{{color:#7c8cff}}table{{border-collapse:collapse;width:100%;margin:16px 0}}
th,td{{padding:8px 12px;border:1px solid #2d3148;text-align:left}}
th{{background:#1a1d27}}.stat{{display:inline-block;background:#1a1d27;
border:1px solid #2d3148;border-radius:8px;padding:16px 24px;margin:8px}}</style>
</head><body>
<h1>Log Analysis Report</h1>
<p>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
<div>
<div class="stat"><b>{r['total']:,}</b><br>Total Requests</div>
<div class="stat"><b>{r['unique_ips']:,}</b><br>Unique IPs</div>
<div class="stat"><b>{hbytes(r['bytes'])}</b><br>Data Served</div>
<div class="stat"><b>{r['e4xx']:,}</b><br>4xx Errors</div>
<div class="stat"><b>{r['e5xx']:,}</b><br>5xx Errors</div>
<div class="stat"><b>{r['sus_count']:,}</b><br>Suspicious</div>
</div>
<h2>Top IPs</h2><table><tr><th>IP</th><th>Requests</th></tr>{rows}</table>
</body></html>"""
    Path(path).write_text(html)
    print(f"  [✓] HTML report saved → {path}")


# ── Tail mode ──────────────────────────────────────────────────────────────────
def tail_mode(path: Path, interval=1.0):
    print(f"  [*] Watching {path} (Ctrl+C to stop)\n")
    with open(path, "r", errors="replace") as f:
        f.seek(0, 2)  # seek to end
        try:
            while True:
                line = f.readline()
                if line:
                    e = parse_line(line)
                    if e:
                        sus = "  ⚠" if is_suspicious(e) else ""
                        print(f"  {e['ip']:<18} {e['status']}  {e['method']:<7} {e['path'][:60]}{sus}")
                else:
                    time.sleep(interval)
        except KeyboardInterrupt:
            print("\n  [*] Tail stopped.")


# ── Entry point ────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(description="Log Analyzer v2")
    ap.add_argument("files", nargs="*", help="Log file(s) to analyze")
    ap.add_argument("--suspicious", action="store_true", help="Show sample suspicious lines")
    ap.add_argument("--geoip",      action="store_true", help="Lookup country/city via ip-api (slow)")
    ap.add_argument("--html",       metavar="FILE",      help="Export HTML report")
    ap.add_argument("--json",       metavar="FILE",      help="Export JSON summary")
    ap.add_argument("--tail",       metavar="FILE",      help="Real-time tail a log file")
    args = ap.parse_args()

    if args.tail:
        tail_mode(Path(args.tail))
        return

    if not args.files:
        ap.error("Provide log file(s) or use --tail FILE")

    entries = []
    for f in args.files:
        p = Path(f)
        if not p.exists():
            print(f"  [!] Not found: {f}")
            continue
        print(f"  [+] Reading {p.name} ({p.stat().st_size:,} bytes)")
        batch = list(read_log(p))
        print(f"      Parsed {len(batch):,} entries")
        entries.extend(batch)

    if not entries:
        sys.exit("[!] No parseable entries found.")

    r = analyze(entries)
    print_report(r, args.suspicious)

    if args.html:
        export_html(r, args.html)

    if args.json:
        safe = {k: (dict(v) if isinstance(v, Counter) else v)
                for k, v in r.items()
                if k not in ("sus_lines",)}
        Path(args.json).write_text(json.dumps(safe, indent=2, default=str))
        print(f"  [✓] JSON saved → {args.json}")


if __name__ == "__main__":
    main()
