# Task 2 — Vulnerability Scanner (Mini Project)

A Python security assessment tool (CLI + Web Dashboard) that discovers open TCP ports, fingerprints service banners and outdated software versions against known CVEs, audits web application security configurations, and generates structured Markdown, JSON, and HTML vulnerability reports.

## Key Features

1. **Port & Banner Scanner (`scanner.py`)**
   - Concurrent TCP port scanning (`ThreadPoolExecutor`) across common security-sensitive ports (`21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 6379, 8000, 8080, 8443, 27017`) or custom port ranges.
   - Active and passive banner grabbing for SSH, FTP, HTTP, and Redis services.
   - Flags exposed plaintext or high-risk network ports (Telnet, FTP, SMB, Redis, MySQL, PostgreSQL, MongoDB, RDP).

2. **Outdated Software & CVE Detection (`versions_db.py`)**
   - Extracts software versions from service banners, `Server` / `X-Powered-By` headers, and HTML script/asset signatures (`Apache`, `nginx`, `OpenSSH`, `vsftpd`, `PHP`, `Werkzeug`, `SimpleHTTP`, `jQuery`, `Redis`).
   - Compares detected versions against patched baselines to surface outdated software, associated CVEs (e.g., `CVE-2021-41773`, `CVE-2011-2523`, `CVE-2024-6387`), severity ratings, and remediation guidance.

3. **Web Application Misconfiguration & TLS Audits (`scanner.py`)**
   - Checks missing security headers (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Strict-Transport-Security`).
   - Detects version disclosure headers, overly permissive CORS (`Access-Control-Allow-Origin: *` + `Allow-Credentials: true`), insecure `Set-Cookie` attributes (`HttpOnly`, `Secure`, `SameSite`), risky HTTP methods (`TRACE`, `PUT`, `DELETE`), directory listing (`Index of /`), and exposed sensitive endpoints (`/.env`, `/.git/HEAD`, `/admin`, `/backup.zip`, `/phpinfo.php`, `/server-status`) with soft-404 baseline filtering.
   - Inspects HTTPS TLS protocol versions and certificate trust.

4. **Multi-Format Reporting & Safe Local Demo Target (`reporter.py`, `demo_target.py`)**
   - Exports findings with overall Risk Score (`0–100`) and Grade (`A–F`) to **Markdown (`.md`)**, **JSON (`.json`)**, and standalone **HTML (`.html`)**.
   - Includes `demo_target.py` — a strictly loopback-only (`127.0.0.1`) intentionally misconfigured target cluster (`Apache/2.4.49`, `PHP/7.4.3`, `OpenSSH_7.4`, `vsFTPd 2.3.4`, `jQuery 2.2.4`, exposed `/.env` & `/.git/HEAD`, permissive CORS, insecure cookie) for safe, ethical local verification.

## Usage

### Run Unit & Integration Tests
```bash
cd "task 2"
python3 -m unittest discover -s tests -v
```

### Run CLI Scan
```bash
cd "task 2"

# Safe loopback demo scan + generate all report formats
python3 cli.py --demo --output reports/sample_demo_report

# Scan a custom local target and web URL
python3 cli.py --host 127.0.0.1 --ports 21,22,80,443,8000-8090 --url http://127.0.0.1:8080 --output reports/custom_scan
```

### Run Web Dashboard
```bash
cd "task 2"
python3 web_app.py
# Open http://127.0.0.1:8002
```

## Proof & Verification

### Generated Reports & Proof Logs
Sample vulnerability assessment proof reports and test execution logs generated from the safe loopback demo target are saved in `reports/`:
- [sample_demo_report.md](reports/sample_demo_report.md)
- [sample_demo_report.json](reports/sample_demo_report.json)
- [sample_demo_report.html](reports/sample_demo_report.html)
- [verification_log.txt](reports/verification_log.txt)

### Screenshots
- **Web Dashboard & Findings**
  ![Vulnerability Scanner Dashboard](screenshots/01_vulnerability_scan_dashboard.png)
- **Standalone Exported HTML Report**
  ![Standalone HTML Vulnerability Report](screenshots/02_vulnerability_report_html.png)

### Unit Tests & CLI Verification
- `python3 -m unittest discover -s tests -v`: **4 tests passed (`OK`)** covering version parsing/comparison, banner CVE matching, port specification parsing, full scan against `DemoTargetCluster`, and JSON/Markdown/HTML report generation.
- `python3 cli.py --demo --output reports/sample_demo_report`: Discovered all 3 open demo ports, identified outdated `Apache/2.4.49`, `OpenSSH 7.4`, `vsftpd 2.3.4`, `PHP 7.4.3`, and `jQuery 2.2.4`, flagged exposed `/.env` and `/.git/HEAD`, permissive CORS, missing security headers, and insecure cookie flags with overall score **100/100 (Grade F)**.
