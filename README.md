# Thiranex Cybersecurity Internship — Tasks 1–4

This repository contains completed implementations, unit/security tests, generated proofs, screenshots, and documentation for Tasks 1 through 4.

## Repository Structure

| Task | Folder | Summary | Tests & Proofs |
| :--- | :--- | :--- | :--- |
| **Task 1** | [`task 1/`](task%201/README.md) | **Password Strength Analyzer** — Entropy & pattern evaluation, CSPRNG alternatives, salted `scrypt` SQLite reuse check, CLI & Web UI | 7 unit tests, Web UI screenshots |
| **Task 2** | [`task 2/`](task%202/README.md) | **Vulnerability Scanner (Mini Project)** — Concurrent port/banner scanner, outdated software CVE matching, web misconfiguration & TLS audits, Markdown/JSON/HTML reporting, safe loopback demo cluster | 4 unit/integration tests, `.md`/`.json`/`.html` scan reports, Web UI & HTML report screenshots |
| **Task 3** | [`task 3/`](task%203/README.md) | **Phishing Email Detection Model** — 240-email dataset, Scikit-learn hybrid pipeline (15 URL/keyword/structural features + TF-IDF), classifier comparison (100% test accuracy), CLI & Web Dashboard | 10 unit tests, confusion matrix & feature importance plots, evaluation reports, Web UI screenshots |
| **Task 4** | [`task 4/`](task%204/README.md) | **Secure Login System** — Argon2id & bcrypt password hashing, allowlist validation & parameterized SQLite SQLi protection, CSRF-protected SHA-256 sessions & logout, brute-force lockout, RFC 6238 TOTP 2FA with offline SVG QR | 11 unit/security tests, cryptographic/SQLi proof JSON, Web UI & 2FA/audit screenshots |

## Setup (Tasks 3 & 4 Dependencies)

Tasks 1 and 2 use only the Python standard library; Tasks 3 and 4 require `scikit-learn`, `pandas`, `matplotlib`, `bcrypt`, `argon2-cffi`, and `pyotp`:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```
