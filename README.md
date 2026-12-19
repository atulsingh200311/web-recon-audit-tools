# Automated Web Recon & Security Audit Tool

A beginner-friendly, modular Python CLI tool for authorized web reconnaissance, non-destructive security configuration auditing, risk grading, scan comparison, and offline reporting. Built with clean, readable, well-commented code suitable for learning, security workshops, and college cybersecurity projects.

> **⚠️ Legal & Ethical Disclaimer (Authorized Use Only)**
>
> This tool is provided **strictly for educational purposes** and **authorized security testing**.
> Do **not** scan, probe, or audit any domain, IP address, or web application unless you **own it** or hold **explicit written permission** from its owner.
> Unauthorized reconnaissance or scanning may violate applicable laws and institutional policies. The author assumes no liability for misuse of this software.

---

## Features

- [x] **DNS & WHOIS Lookup** (`modules/dns_whois.py`) — Resolves `A` records in `quick` mode and `A`, `AAAA`, `MX`, `NS`, `TXT` plus WHOIS metadata in `full` mode (skips cleanly for local targets).
- [x] **SSL/TLS Certificate Audit** (`modules/ssl_check.py`) — Checks TLS version, issuer, subject, validity dates, days remaining, and `<30` day expiration warnings.
- [x] **Passive Subdomain Discovery** (`modules/subdomain_enum.py`) — Queries Certificate Transparency logs via `crt.sh` in `full` mode (capped at 50 entries, no direct traffic to target).
- [x] **Multithreaded TCP Port Scanner** (`modules/port_scanner.py`) — Scans 12 (`quick`) or 28 (`full`) common ports with lightweight banner grabbing and `High` / `Medium` / `Info` risk tagging.
- [x] **OWASP HTTP Security Headers Audit** (`modules/http_headers.py`) — Checks 6 core security headers, tech-stack version disclosure headers, and `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`). Automatically bypasses system proxies for local targets.
- [x] **Deep HTTP/HTTPS Misconfiguration Analyzer** (`modules/http_deep_audit.py`) — Non-destructive checks for HTTP→HTTPS redirects & HSTS strength, Weak CSP directives, CORS reflection, `OPTIONS` allowed methods, and passive WAF/CDN fingerprinting.
- [x] **Directory & Path Enumeration** (`modules/dir_enum.py`) — Checks `/robots.txt` (`Disallow:` entries), `/sitemap.xml`, soft-404 baseline detection, and scans 15 (`quick`) or 60 (`full`) common paths (skipped automatically if target HTTP is unreachable).
- [x] **Fail-Closed Security Score & Risk Grade** (`utils/scoring.py`) — Transparent `0–100` score, letter grade (`A`–`F`), risk level, and itemized remediation tips. Returns `Incomplete` / `N/A` instead of `100 / A` when the primary HTTP audit fails.
- [x] **Offline HTML, JSON & Markdown Reports** (`utils/report_gen.py`, `reports/template.html`) — Self-contained HTML (inline CSS, no external CDNs, Jinja2 autoescaping), structured JSON, and copy-paste-ready Markdown reports.
- [x] **Scan Diff Comparison (`--compare`)** (`utils/diff_checker.py`) — Compares two saved JSON reports to show score delta, added/removed ports, fixed/regressed headers, subdomains, and paths.
- [x] **SQLite Scan History (`--history`)** (`utils/history_db.py`) — Records completed scans locally in `reports/recon_history.db` and prints score trends across repeated runs.
- [x] **Multi-Target Batch Scope Engine** (`utils/scope.py`) — Supports `-l/--list`, exact/wildcard `--exclude` rules, and thread-safe `--rate-limit` (RPS cap).
- [x] **Offline Unit Tests** (`tests/`) — 17 automated `unittest` / `unittest.mock` tests requiring zero live internet access.

---

## Installation

### Prerequisites
- Python **3.10+**

### Windows (PowerShell)
```powershell
git clone <your-repo-url>
cd "web recon"
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Linux / macOS
```bash
git clone <your-repo-url>
cd "web recon"
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## Usage Examples

### Single Target Scan
```bash
# Quick scan (exports JSON, HTML, and Markdown reports to reports/output/)
python main.py -t https://example.com --mode quick

# Full scan (adds full DNS, WHOIS, crt.sh subdomains, 28 ports, 60 paths)
python main.py -t https://example.com --mode full

# Run without saving report files
python main.py -t http://127.0.0.1:8000 --mode quick --no-report
```

### Multi-Target Batch Scan with Exclusions & Rate Limiting
```bash
python main.py -l examples/targets.example.txt --exclude examples/exclude.example.txt --mode quick --rate-limit 5
```

### Compare Two Saved JSON Reports
```bash
python main.py --compare reports/output/old.json reports/output/new.json
```

### View Local SQLite Scan History
```bash
python main.py --history 5
```

### Run Offline Unit Tests
```bash
python -m unittest discover -s tests -v
```

---

## CLI Arguments

| Option | Description | Default |
| --- | --- | --- |
| `-t`, `--target` | Single target URL, domain, or IP address | — |
| `-l`, `--list` | Text file with target URLs/domains (one per line) | — |
| `--exclude` | Text file with out-of-scope hostnames or wildcard patterns (`*.domain.com`) | — |
| `--rate-limit` | Maximum outgoing HTTP requests per second (minimum `0.5`) | `5.0` |
| `--mode` | Scan mode (`quick` or `full`) | `quick` |
| `--compare OLD_JSON NEW_JSON` | Compare two previous JSON scan reports | — |
| `--history [N]` | Display the last `N` scans recorded in `reports/recon_history.db` | `10` |
| `--output` | Output directory for generated reports | `reports/output` |
| `--no-report` | Skip exporting JSON, HTML, and Markdown reports | `False` |

---

## Project Structure

```text
web recon/
├── .gitignore                   # Ignores venv, caches, local DB, and generated reports
├── LICENSE                      # MIT License
├── README.md                    # Documentation and legal disclaimer
├── main.py                      # CLI entry point (argparse + rich dashboard)
├── requirements.txt             # External dependencies
├── examples/
│   ├── targets.example.txt      # Sample multi-target list
│   └── exclude.example.txt      # Sample out-of-scope exclusion list
├── wordlists/
│   └── common_dirs.txt          # 60 common web paths
├── modules/
│   ├── __init__.py
│   ├── dns_whois.py             # DNS & WHOIS lookup
│   ├── ssl_check.py             # SSL/TLS certificate audit
│   ├── subdomain_enum.py        # Passive crt.sh subdomain discovery
│   ├── port_scanner.py          # Multithreaded TCP port scanner + banner grabbing
│   ├── http_headers.py          # OWASP headers, tech-stack & cookie audit
│   ├── http_deep_audit.py       # HTTPS redirect, Weak CSP, CORS, OPTIONS & WAF/CDN
│   └── dir_enum.py              # Directory/path enumeration + soft-404 check
├── utils/
│   ├── __init__.py
│   ├── validator.py             # Target validation & URL parsing
│   ├── scope.py                 # Batch list loader, exclusion matcher & RateLimiter
│   ├── scoring.py               # Fail-closed 0-100 scoring & grading engine
│   ├── diff_checker.py          # JSON scan report diff comparator
│   ├── history_db.py            # Local SQLite scan history manager
│   └── report_gen.py            # JSON, Jinja2 HTML & Markdown report exporter
├── reports/
│   ├── template.html            # Self-contained offline Jinja2 HTML template
│   └── output/
│       └── .gitkeep             # Output folder for generated reports (ignored in git)
└── tests/
    ├── __init__.py
    ├── test_deep_audit_and_scoring.py
    ├── test_scope_and_ratelimit.py
    └── test_markdown_and_history.py
```

---

## License

This project is released under the [MIT License](LICENSE).
