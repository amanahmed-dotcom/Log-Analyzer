# Log Analyzer v2

Web server log parser with brute-force detection, timeline chart, GeoIP lookup, HTML report export, and real-time tail mode.

## Install
```bash
pip install requests    # only needed for --geoip
```

## Run
```bash
python log_analyzer.py access.log
python log_analyzer.py /var/log/nginx/*.log --suspicious
python log_analyzer.py access.log --geoip --html report.html
python log_analyzer.py access.log --json results.json
python log_analyzer.py --tail /var/log/nginx/access.log
```

## Features
- Parses Apache/Nginx Combined Log Format + generic fallback
- Brute-force detection: IPs with 10+ 401/403 in 60-second window
- Hourly traffic timeline (ASCII bar chart)
- Suspicious request detection (SQLi, XSS, path traversal, probing)
- `--tail` mode: watch a live log file in real-time
- `--html FILE`: export standalone HTML report
- `--json FILE`: export machine-readable JSON summary
- `--geoip`: enrich top IPs with country/city/ISP
