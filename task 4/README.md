# Task 4: Secure Login & 2FA System

A local Python authentication and session-security application demonstrating industry-standard password hashing, strict input validation, SQL injection protection, CSRF-protected sessions, brute-force lockout, RFC 6238 TOTP 2FA with offline SVG QR generation, and live security audit inspection.

## Architecture

- [`security.py`](security.py): Password hashing & verification supporting both **Argon2id** (`argon2-cffi`, default: `t=3`, `m=65536`, `p=2`) and **bcrypt** (`bcrypt`, `rounds=12`), `secrets.token_urlsafe(32)` session/CSRF token generation, SHA-256 token digesting, constant-time comparisons (`secrets.compare_digest`), and RFC 6238 TOTP generation/verification (`pyotp`, `valid_window=1`).
- [`qr_svg.py`](qr_svg.py): Pure-Python ISO/IEC 18004 QR code generator producing inline `<svg>` QR codes for `otpauth://` URIs with zero external dependencies or network requests.
- [`validation.py`](validation.py): Strict allowlist validation for usernames (`3-32` chars `[A-Za-z0-9._-]`, rejecting SQL comment/meta patterns), email format validation, strong password policy (`>= 8` chars with upper, lower, digit, and symbol), 6-digit TOTP codes, and SQLi pattern telemetry detection.
- [`db.py`](db.py): Thread-safe SQLite repository (`auth.db`) using **strictly parameterized `?` queries** across all statements (`users`, `sessions`, `pending_2fa`, `auth_events`). Never stores plaintext passwords or raw session/pending-2FA tokens. Implements temporary account lockout after 5 consecutive failed attempts.
- [`web_app.py`](web_app.py): `ThreadingHTTPServer` listening on `http://127.0.0.1:8004` serving the web UI and JSON API with `HttpOnly; SameSite=Lax; Path=/` session cookies, CSRF validation (`X-CSRF-Token`), and strict HTTP security headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`).
- [`static/index.html`](static/index.html): Dark-slate single-page Web UI featuring Register (Argon2id/bcrypt selector + live policy indicator), Login (with optional 2FA challenge step), Authenticated Dashboard (session digest info, CSRF-protected Logout, 2FA QR enrollment & offline test code generator), and a Security & SQLi Audit Inspector.
- [`tests/test_auth.py`](tests/test_auth.py): Comprehensive `unittest` suite covering crypto primitives, SQLite zero-plaintext guarantees, input validation, SQLi neutralization, cookie/security headers, CSRF enforcement, brute-force lockout, and end-to-end TOTP 2FA flows.

## Security Controls Implemented

| Control | Implementation |
| --- | --- |
| Password Storage | Argon2id (default) or bcrypt (`$2b$12$`); no plaintext stored |
| Session Tokens | 256-bit `secrets.token_urlsafe(32)` in `HttpOnly; SameSite=Lax; Path=/` cookie; only SHA-256 digest stored in SQLite |
| SQL Injection Defense | Strict input allowlist (`validation.py`) + 100% `?`-parameterized SQL (`db.py`) |
| CSRF Protection | Per-session random token checked in constant time via `X-CSRF-Token` on state-changing routes |
| Brute-Force Lockout | 5 consecutive failed attempts lock the account for 300s (`HTTP 429`) |
| Two-Factor Auth | RFC 6238 TOTP (`pyotp`, `valid_window=1`), offline SVG QR code, single-use pending 2FA challenge |
| HTTP Hardening | `CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` |

## Running the Web Application

```bash
cd "task 4"
/home/ritzz/Documents/thiranex/.venv/bin/python web_app.py
```

Then open `http://127.0.0.1:8004` in your browser. Optional flags:

- `--host 127.0.0.1`
- `--port 8004`
- `--db auth.db`

## API Endpoints

- `POST /api/register` — Create user with Argon2id or bcrypt hash
- `POST /api/login` — Authenticate password; returns session cookie or `{"status": "2fa_required", "pending_token": ...}`
- `POST /api/login/2fa` — Verify 6-digit TOTP against `pending_token` to complete login
- `POST /api/logout` — CSRF-protected session revocation and cookie clearing
- `GET /api/me` — Current authenticated user, masked hash prefix, session digest metadata, and CSRF token
- `POST /api/2fa/setup` — CSRF-protected TOTP secret, `otpauth://` URI, and inline SVG QR generation
- `POST /api/2fa/enable` — CSRF-protected 6-digit TOTP verification to activate 2FA
- `POST /api/2fa/disable` — CSRF-protected 2FA deactivation (verifies current TOTP code or password)
- `GET /api/security-inspect` — Sanitized inspection of masked password digests, active session count, and `auth_events` audit log

## Running Tests

```bash
cd "task 4"
/home/ritzz/Documents/thiranex/.venv/bin/python -m unittest discover -s tests -v
```

## Proof & Verification

### Web UI Screenshots
- **Authenticated Dashboard & RFC 6238 TOTP 2FA Enrollment**
  ![Authenticated Dashboard and 2FA](screenshots/01_authenticated_dashboard_2fa.png)
- **CSRF-Protected Logout & SQL Injection Defense Probe**
  ![SQLi Blocked and Logout Audit](screenshots/02_sqli_blocked_and_logout.png)

### Unit & Security Tests & Cryptographic Proof
- **Unit & Security Test Log**: [verification_log.txt](reports/verification_log.txt) — All **11 tests pass (`OK`)**, verifying Argon2id & bcrypt password hashing, zero plaintext passwords or raw tokens inside SQLite, input allowlist rejections, parameterized SQLi neutralization & HTTP SQLi blocking/logging, CSRF token enforcement, security headers & `HttpOnly; SameSite=Lax` cookie attributes, 5-attempt brute-force lockout, and end-to-end TOTP 2FA setup/login/disable flows.
- **Cryptographic & SQLi Inspection Proof**: [verification_proof.json](reports/verification_proof.json) — Machine-generated proof showing masked `$argon2id$` / `$2b$12$` password hashes, SHA-256 session token digesting, TOTP verification, and blocked `' OR '1'='1` SQL injection attempt.

