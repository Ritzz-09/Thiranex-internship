"""Known vulnerable software versions, risky port profiles, and security header baselines."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SoftwareAdvisory:
    product: str
    pattern: re.Pattern[str]
    fixed_version: tuple[int, ...]
    fixed_version_str: str
    severity: str
    cves: tuple[str, ...]
    summary: str
    remediation: str


def parse_version(ver_str: str) -> tuple[int, ...]:
    """Parse a dotted numeric version string like '2.4.49' into a comparable tuple."""
    parts = re.findall(r"\d+", ver_str)
    return tuple(int(p) for p in parts[:4]) if parts else (0,)


def is_version_outdated(detected: str, fixed: tuple[int, ...]) -> bool:
    """Return True when the detected version tuple is strictly older than fixed."""
    parsed = parse_version(detected)
    max_len = max(len(parsed), len(fixed))
    padded_det = parsed + (0,) * (max_len - len(parsed))
    padded_fix = fixed + (0,) * (max_len - len(fixed))
    return padded_det < padded_fix


SOFTWARE_ADVISORIES: tuple[SoftwareAdvisory, ...] = (
    SoftwareAdvisory(
        product="Apache HTTP Server",
        pattern=re.compile(r"Apache/(\d+(?:\.\d+){1,3})", re.IGNORECASE),
        fixed_version=(2, 4, 59),
        fixed_version_str="2.4.59",
        severity="Critical",
        cves=("CVE-2021-41773", "CVE-2021-42013", "CVE-2024-27316"),
        summary="Outdated Apache HTTP Server version vulnerable to path traversal / RCE (2.4.49-2.4.50) and HTTP/2 DoS flaws.",
        remediation="Upgrade Apache HTTP Server to 2.4.59+ and set 'ServerTokens Prod' & 'ServerSignature Off'.",
    ),
    SoftwareAdvisory(
        product="nginx",
        pattern=re.compile(r"nginx/(\d+(?:\.\d+){1,3})", re.IGNORECASE),
        fixed_version=(1, 26, 0),
        fixed_version_str="1.26.0",
        severity="High",
        cves=("CVE-2021-23017", "CVE-2022-41741", "CVE-2023-44487"),
        summary="Outdated nginx release exposed to DNS resolver memory corruption, MP4 module flaws, and HTTP/2 Rapid Reset.",
        remediation="Upgrade nginx to 1.26.0+ (stable) and set 'server_tokens off;'.",
    ),
    SoftwareAdvisory(
        product="OpenSSH",
        pattern=re.compile(r"OpenSSH[_\s-]+(\d+(?:\.\d+){1,2})", re.IGNORECASE),
        fixed_version=(9, 8, 0),
        fixed_version_str="9.8",
        severity="Critical",
        cves=("CVE-2024-6387", "CVE-2023-38408", "CVE-2018-15473"),
        summary="Outdated OpenSSH server potentially affected by regreSSHion unauthenticated RCE or user enumeration flaws.",
        remediation="Upgrade OpenSSH to 9.8p1+ and restrict SSH access with key-only auth & firewall rules.",
    ),
    SoftwareAdvisory(
        product="vsftpd",
        pattern=re.compile(r"vsftpd\s+(\d+(?:\.\d+){1,3})", re.IGNORECASE),
        fixed_version=(3, 0, 5),
        fixed_version_str="3.0.5",
        severity="Critical",
        cves=("CVE-2011-2523", "CVE-2021-3618"),
        summary="Outdated vsftpd FTP daemon (2.3.4 contained a notorious backdoor; older builds also lack modern TLS protections).",
        remediation="Replace plain FTP with SFTP/SSH or upgrade vsftpd to 3.0.5+ with strict TLS enforcement.",
    ),
    SoftwareAdvisory(
        product="PHP",
        pattern=re.compile(r"PHP/(\d+(?:\.\d+){1,3})", re.IGNORECASE),
        fixed_version=(8, 3, 0),
        fixed_version_str="8.3.0",
        severity="High",
        cves=("CVE-2024-4577", "CVE-2023-3824", "EOL-PHP-7"),
        summary="End-of-life or outdated PHP runtime missing active security patches and exposed via X-Powered-By.",
        remediation="Upgrade PHP to a supported 8.3+ release and set 'expose_php = Off' in php.ini.",
    ),
    SoftwareAdvisory(
        product="Werkzeug",
        pattern=re.compile(r"Werkzeug/(\d+(?:\.\d+){1,3})", re.IGNORECASE),
        fixed_version=(3, 0, 3),
        fixed_version_str="3.0.3",
        severity="Medium",
        cves=("CVE-2024-34069", "CVE-2023-25577"),
        summary="Development WSGI server/Werkzeug version exposed in production or affected by debugger/multipart parsing flaws.",
        remediation="Upgrade Werkzeug to 3.0.3+ and run behind a production WSGI server (gunicorn/uvicorn) + reverse proxy.",
    ),
    SoftwareAdvisory(
        product="Python SimpleHTTP",
        pattern=re.compile(r"SimpleHTTP/(\d+(?:\.\d+){1,2})\s+Python/(\d+(?:\.\d+){1,3})", re.IGNORECASE),
        fixed_version=(99, 0, 0),
        fixed_version_str="Production WSGI/ASGI Server",
        severity="Medium",
        cves=("CWE-1188",),
        summary="Python's built-in SimpleHTTPServer is intended for local testing only and lacks TLS, rate limiting, and hardening.",
        remediation="Serve production web applications via nginx/Caddy in front of gunicorn or uvicorn.",
    ),
    SoftwareAdvisory(
        product="jQuery",
        pattern=re.compile(r"jquery[-/@\s]*(\d+(?:\.\d+){1,2})", re.IGNORECASE),
        fixed_version=(3, 5, 0),
        fixed_version_str="3.5.0",
        severity="Medium",
        cves=("CVE-2020-11022", "CVE-2020-11023", "CVE-2019-11358"),
        summary="Outdated client-side jQuery library vulnerable to DOM-based Cross-Site Scripting (XSS) and prototype pollution.",
        remediation="Upgrade jQuery to 3.5.0+ (preferably 3.7.x) and enforce a strict Content-Security-Policy.",
    ),
    SoftwareAdvisory(
        product="Redis",
        pattern=re.compile(r"redis_version:(\d+(?:\.\d+){1,3})", re.IGNORECASE),
        fixed_version=(7, 2, 5),
        fixed_version_str="7.2.5",
        severity="High",
        cves=("CVE-2023-41056", "CVE-2022-24735"),
        summary="Outdated or network-exposed Redis instance susceptible to memory safety issues or unauthenticated data access.",
        remediation="Upgrade Redis to 7.2.5+, bind to localhost/private VPC, and require strong ACL authentication.",
    ),
)


COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}


RISKY_PORT_PROFILES: dict[int, tuple[str, str, str]] = {
    21: (
        "High",
        "Cleartext FTP service exposed",
        "Disable plain FTP or migrate to SFTP/FTPS and disable anonymous login.",
    ),
    23: (
        "Critical",
        "Unencrypted Telnet remote shell exposed",
        "Disable Telnet immediately and use SSH with key-based authentication.",
    ),
    139: (
        "High",
        "Legacy NetBIOS port exposed",
        "Block NetBIOS (139/TCP) at host and perimeter firewalls.",
    ),
    445: (
        "High",
        "SMB file-sharing port exposed",
        "Restrict SMB (445/TCP) to trusted internal subnets via VPN/firewall and disable SMBv1.",
    ),
    3306: (
        "High",
        "MySQL database port reachable on network",
        "Bind MySQL to 127.0.0.1 or private subnet and enforce TLS + least-privilege accounts.",
    ),
    3389: (
        "High",
        "RDP remote desktop exposed",
        "Place RDP behind a VPN/Zero-Trust gateway and enforce NLA + MFA.",
    ),
    5432: (
        "Medium",
        "PostgreSQL port reachable on network",
        "Restrict PostgreSQL access via pg_hba.conf and firewall rules.",
    ),
    6379: (
        "Critical",
        "Redis in-memory store port exposed",
        "Bind Redis to loopback, require ACL password auth, and block 6379/TCP externally.",
    ),
    27017: (
        "High",
        "MongoDB database port exposed",
        "Bind MongoDB to loopback/private network and enable SCRAM authentication.",
    ),
}


REQUIRED_SECURITY_HEADERS: dict[str, tuple[str, str, str]] = {
    "Content-Security-Policy": (
        "Medium",
        "Missing Content-Security-Policy (CSP) header",
        "Define a restrictive CSP (e.g., default-src 'self'; object-src 'none') to mitigate XSS.",
    ),
    "X-Frame-Options": (
        "Medium",
        "Missing X-Frame-Options clickjacking defense",
        "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' (and CSP frame-ancestors).",
    ),
    "X-Content-Type-Options": (
        "Low",
        "Missing X-Content-Type-Options MIME-sniffing protection",
        "Set 'X-Content-Type-Options: nosniff' on all responses.",
    ),
    "Referrer-Policy": (
        "Low",
        "Missing Referrer-Policy header",
        "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
    ),
    "Permissions-Policy": (
        "Low",
        "Missing Permissions-Policy header",
        "Set 'Permissions-Policy' to disable unused browser features (camera, microphone, geolocation).",
    ),
}


SENSITIVE_PATHS: tuple[tuple[str, str, str, str], ...] = (
    (
        "/.env",
        "Critical",
        "Exposed environment configuration file (/.env)",
        "Remove .env from web root and block dotfile access in web server configuration.",
    ),
    (
        "/.git/HEAD",
        "Critical",
        "Exposed Git repository metadata (/.git/HEAD)",
        "Deny public access to .git directories and rotate any secrets committed in history.",
    ),
    (
        "/admin",
        "Medium",
        "Publicly accessible administrative endpoint (/admin)",
        "Restrict /admin by IP/VPN, enforce strong authentication, and enable MFA.",
    ),
    (
        "/backup.zip",
        "High",
        "Exposed backup archive (/backup.zip)",
        "Remove backup archives from publicly served web directories.",
    ),
    (
        "/phpinfo.php",
        "Medium",
        "Exposed PHP diagnostics page (/phpinfo.php)",
        "Delete phpinfo diagnostic scripts from production servers.",
    ),
    (
        "/server-status",
        "Medium",
        "Exposed server status endpoint (/server-status)",
        "Restrict server status endpoints to localhost or internal monitoring networks.",
    ),
)
