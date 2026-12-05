# Vulnerability Assessment Report — `127.0.0.1`

- **Target Host**: `127.0.0.1`
- **Target Web URL**: `http://127.0.0.1:40057`
- **Scan Timestamp (UTC)**: `2026-12-05T12:23:21.866840+00:00`
- **Duration**: `1.246s` (3 ports scanned)
- **Risk Score / Grade**: **100/100 (Grade F)**

## Severity Breakdown

| Critical | High | Medium | Low | Info | Total |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 5 | 2 | 8 | 5 | 0 | 20 |

## Open Ports & Service Banners

| Port | Service | State | Banner |
| :---: | :--- | :---: | :--- |
| `33429/tcp` | unknown | open | `220 (vsFTPd 2.3.4)` |
| `35291/tcp` | unknown | open | `SSH-2.0-OpenSSH_7.4p1 Ubuntu-10` |
| `40057/tcp` | unknown | open | `Server: Apache/2.4.49 (Unix)` |

## Detected Software Versions

| Product | Version | Status | Source |
| :--- | :--- | :---: | :--- |
| vsftpd | `2.3.4` | **Outdated** | 127.0.0.1:33429 (unknown banner) |
| OpenSSH | `7.4` | **Outdated** | 127.0.0.1:35291 (unknown banner) |
| Apache HTTP Server | `2.4.49` | **Outdated** | 127.0.0.1:40057 (unknown banner) |
| PHP | `7.4.3` | **Outdated** | X-Powered-By header (http://127.0.0.1:40057) |
| jQuery | `2.2.4` | **Outdated** | HTML body (http://127.0.0.1:40057) |

## Vulnerability Findings & Remediation

### 1. [CRITICAL] Exposed Git repository metadata (/.git/HEAD)
- **Category**: Exposed Sensitive Resource (`WEB-EXPOSED-GIT_HEAD`)
- **Target**: `http://127.0.0.1:40057/.git/HEAD`
- **Evidence**: HTTP 200 returned (21 bytes). Snippet: 'ref: refs/heads/main'
- **Remediation**: Deny public access to .git directories and rotate any secrets committed in history.

### 2. [CRITICAL] Exposed environment configuration file (/.env)
- **Category**: Exposed Sensitive Resource (`WEB-EXPOSED-ENV`)
- **Target**: `http://127.0.0.1:40057/.env`
- **Evidence**: HTTP 200 returned (57 bytes). Snippet: 'DB_USER=root DB_PASS=demo_secret_not_real APP_DEBUG=true'
- **Remediation**: Remove .env from web root and block dotfile access in web server configuration.

### 3. [CRITICAL] Outdated Apache HTTP Server (2.4.49) (CVE-2021-41773, CVE-2021-42013, CVE-2024-27316)
- **Category**: Outdated Software (`SW-APACHE_HTTP_SERVER`)
- **Target**: `127.0.0.1:40057 (unknown banner)`
- **Evidence**: Detected 'Apache/2.4.49' (recommended >= 2.4.59). Outdated Apache HTTP Server version vulnerable to path traversal / RCE (2.4.49-2.4.50) and HTTP/2 DoS flaws.
- **Remediation**: Upgrade Apache HTTP Server to 2.4.59+ and set 'ServerTokens Prod' & 'ServerSignature Off'.

### 4. [CRITICAL] Outdated OpenSSH (7.4) (CVE-2024-6387, CVE-2023-38408, CVE-2018-15473)
- **Category**: Outdated Software (`SW-OPENSSH`)
- **Target**: `127.0.0.1:35291 (unknown banner)`
- **Evidence**: Detected 'OpenSSH_7.4' (recommended >= 9.8). Outdated OpenSSH server potentially affected by regreSSHion unauthenticated RCE or user enumeration flaws.
- **Remediation**: Upgrade OpenSSH to 9.8p1+ and restrict SSH access with key-only auth & firewall rules.

### 5. [CRITICAL] Outdated vsftpd (2.3.4) (CVE-2011-2523, CVE-2021-3618)
- **Category**: Outdated Software (`SW-VSFTPD`)
- **Target**: `127.0.0.1:33429 (unknown banner)`
- **Evidence**: Detected 'vsFTPd 2.3.4' (recommended >= 3.0.5). Outdated vsftpd FTP daemon (2.3.4 contained a notorious backdoor; older builds also lack modern TLS protections).
- **Remediation**: Replace plain FTP with SFTP/SSH or upgrade vsftpd to 3.0.5+ with strict TLS enforcement.

### 6. [HIGH] Outdated PHP (7.4.3) (CVE-2024-4577, CVE-2023-3824, EOL-PHP-7)
- **Category**: Outdated Software (`SW-PHP`)
- **Target**: `X-Powered-By header (http://127.0.0.1:40057)`
- **Evidence**: Detected 'PHP/7.4.3' (recommended >= 8.3.0). End-of-life or outdated PHP runtime missing active security patches and exposed via X-Powered-By.
- **Remediation**: Upgrade PHP to a supported 8.3+ release and set 'expose_php = Off' in php.ini.

### 7. [HIGH] Overly permissive CORS policy
- **Category**: Weak Configuration (`WEB-PERMISSIVE-CORS`)
- **Target**: `http://127.0.0.1:40057`
- **Evidence**: Access-Control-Allow-Origin: * (Allow-Credentials: true)
- **Remediation**: Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.

### 8. [MEDIUM] Cookie 'PHPSESSID' missing security attributes
- **Category**: Weak Configuration (`WEB-INSECURE-COOKIE-PHPSESSID`)
- **Target**: `http://127.0.0.1:40057`
- **Evidence**: Set-Cookie 'PHPSESSID=demo_session_token_12345; Path=/' lacks: HttpOnly, SameSite.
- **Remediation**: Set HttpOnly, Secure (over HTTPS), and SameSite=Lax/Strict on session cookies.

### 9. [MEDIUM] Directory listing enabled on /uploads/
- **Category**: Weak Configuration (`WEB-DIR-LISTING-/uploads/`)
- **Target**: `http://127.0.0.1:40057/uploads/`
- **Evidence**: Response contains 'Index of /' directory index.
- **Remediation**: Disable directory auto-indexing ('Options -Indexes' in Apache or 'autoindex off' in nginx).

### 10. [MEDIUM] Missing Content-Security-Policy (CSP) header
- **Category**: Weak Configuration (`WEB-MISSING-CONTENT-SECURITY-POLICY`)
- **Target**: `http://127.0.0.1:40057`
- **Evidence**: Header 'Content-Security-Policy' absent in HTTP 200 response.
- **Remediation**: Define a restrictive CSP (e.g., default-src 'self'; object-src 'none') to mitigate XSS.

### 11. [MEDIUM] Missing X-Frame-Options clickjacking defense
- **Category**: Weak Configuration (`WEB-MISSING-X-FRAME-OPTIONS`)
- **Target**: `http://127.0.0.1:40057`
- **Evidence**: Header 'X-Frame-Options' absent in HTTP 200 response.
- **Remediation**: Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' (and CSP frame-ancestors).

### 12. [MEDIUM] Outdated jQuery (2.2.4) (CVE-2020-11022, CVE-2020-11023, CVE-2019-11358)
- **Category**: Outdated Software (`SW-JQUERY`)
- **Target**: `HTML body (http://127.0.0.1:40057)`
- **Evidence**: Detected 'jquery-2.2.4' (recommended >= 3.5.0). Outdated client-side jQuery library vulnerable to DOM-based Cross-Site Scripting (XSS) and prototype pollution.
- **Remediation**: Upgrade jQuery to 3.5.0+ (preferably 3.7.x) and enforce a strict Content-Security-Policy.

### 13. [MEDIUM] Potentially dangerous HTTP methods enabled (TRACE, PUT)
- **Category**: Weak Configuration (`WEB-RISKY-METHODS`)
- **Target**: `http://127.0.0.1:40057`
- **Evidence**: OPTIONS returned Allow: GET, POST, OPTIONS, TRACE, PUT
- **Remediation**: Disable TRACE and unnecessary WebDAV/state-changing HTTP methods on public endpoints.

### 14. [MEDIUM] Publicly accessible administrative endpoint (/admin)
- **Category**: Exposed Sensitive Resource (`WEB-EXPOSED-ADMIN`)
- **Target**: `http://127.0.0.1:40057/admin`
- **Evidence**: HTTP 200 returned (71 bytes). Snippet: '<html><body><h1>Admin Console (Unauthenticated Demo)</h1></body></html>'
- **Remediation**: Restrict /admin by IP/VPN, enforce strong authentication, and enable MFA.

### 15. [MEDIUM] Unencrypted HTTP transport
- **Category**: Weak Configuration (`WEB-NO-HTTPS`)
- **Target**: `http://127.0.0.1:40057`
- **Evidence**: Target uses plaintext HTTP instead of HTTPS.
- **Remediation**: Enforce HTTPS with TLS 1.2+/1.3 and enable HTTP Strict-Transport-Security (HSTS).

### 16. [LOW] Framework/runtime disclosed via X-Powered-By
- **Category**: Information Disclosure (`WEB-XPOWEREDBY-DISCLOSURE`)
- **Target**: `http://127.0.0.1:40057`
- **Evidence**: X-Powered-By: PHP/7.4.3
- **Remediation**: Remove the X-Powered-By header from application responses.

### 17. [LOW] Missing Permissions-Policy header
- **Category**: Weak Configuration (`WEB-MISSING-PERMISSIONS-POLICY`)
- **Target**: `http://127.0.0.1:40057`
- **Evidence**: Header 'Permissions-Policy' absent in HTTP 200 response.
- **Remediation**: Set 'Permissions-Policy' to disable unused browser features (camera, microphone, geolocation).

### 18. [LOW] Missing Referrer-Policy header
- **Category**: Weak Configuration (`WEB-MISSING-REFERRER-POLICY`)
- **Target**: `http://127.0.0.1:40057`
- **Evidence**: Header 'Referrer-Policy' absent in HTTP 200 response.
- **Remediation**: Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.

### 19. [LOW] Missing X-Content-Type-Options MIME-sniffing protection
- **Category**: Weak Configuration (`WEB-MISSING-X-CONTENT-TYPE-OPTIONS`)
- **Target**: `http://127.0.0.1:40057`
- **Evidence**: Header 'X-Content-Type-Options' absent in HTTP 200 response.
- **Remediation**: Set 'X-Content-Type-Options: nosniff' on all responses.

### 20. [LOW] Server version banner disclosed in HTTP header
- **Category**: Information Disclosure (`WEB-SERVER-DISCLOSURE`)
- **Target**: `http://127.0.0.1:40057`
- **Evidence**: Server: Apache/2.4.49 (Unix)
- **Remediation**: Strip detailed product versions from the Server response header.
