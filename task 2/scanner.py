"""Network Port, Software Version, and Web Configuration Vulnerability Scanner."""

from __future__ import annotations

import concurrent.futures
import http.client
import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from versions_db import (
    COMMON_PORTS,
    REQUIRED_SECURITY_HEADERS,
    RISKY_PORT_PROFILES,
    SENSITIVE_PATHS,
    SOFTWARE_ADVISORIES,
    is_version_outdated,
)

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
SEVERITY_WEIGHTS = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Info": 0}


@dataclass(frozen=True)
class PortResult:
    port: int
    service: str
    state: str
    banner: str = ""


@dataclass(frozen=True)
class VulnerabilityFinding:
    finding_id: str
    category: str
    title: str
    severity: str
    target: str
    evidence: str
    remediation: str
    cves: tuple[str, ...] = ()


@dataclass
class ScanReport:
    target_host: str
    target_url: str | None
    started_at: str
    duration_seconds: float
    open_ports: list[PortResult] = field(default_factory=list)
    findings: list[VulnerabilityFinding] = field(default_factory=list)
    detected_software: list[dict[str, str]] = field(default_factory=list)
    scanned_port_count: int = 0
    risk_score: int = 0
    risk_grade: str = "A"
    severity_counts: dict[str, int] = field(default_factory=dict)


def parse_ports(port_spec: str | None) -> list[int]:
    """Parse a comma-separated port list/range like '22,80,8000-8010'."""
    if not port_spec or not port_spec.strip():
        return sorted(COMMON_PORTS.keys())
    ports: set[int] = set()
    for part in port_spec.split(","):
        item = part.strip()
        if not item:
            continue
        if "-" in item:
            start_s, end_s = item.split("-", 1)
            start_p, end_p = int(start_s), int(end_s)
            if not (1 <= start_p <= 65535 and 1 <= end_p <= 65535 and start_p <= end_p):
                raise ValueError(f"Invalid port range: {item}")
            if end_p - start_p > 2000:
                raise ValueError("Port range per segment cannot exceed 2000 ports")
            ports.update(range(start_p, end_p + 1))
        else:
            p = int(item)
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid port number: {p}")
            ports.add(p)
    return sorted(ports)


def _grab_banner(sock: socket.socket, port: int, host: str) -> str:
    """Attempt passive banner grab, falling back to an HTTP HEAD probe."""
    sock.settimeout(1.2)
    try:
        initial = sock.recv(1024)
        if initial:
            return initial.decode("utf-8", errors="replace").strip().splitlines()[0][:180]
    except (socket.timeout, OSError):
        pass

    # If silent (like HTTP or Redis), probe gently
    try:
        if port in {80, 443, 8000, 8080, 8443} or port >= 8000:
            probe = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", errors="ignore")
            sock.sendall(probe)
            resp = sock.recv(1024).decode("utf-8", errors="replace")
            for line in resp.splitlines():
                if line.lower().startswith("server:"):
                    return line.strip()[:180]
            if resp.strip():
                return resp.strip().splitlines()[0][:180]
        elif port == 6379:
            sock.sendall(b"INFO server\r\n")
            resp = sock.recv(1024).decode("utf-8", errors="replace")
            for line in resp.splitlines():
                if "redis_version:" in line:
                    return line.strip()[:180]
    except OSError:
        pass
    return ""


def scan_single_port(host: str, port: int, timeout: float = 0.8) -> PortResult | None:
    """Return PortResult if TCP port is open, otherwise None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) != 0:
                return None
            service = COMMON_PORTS.get(port)
            if not service:
                try:
                    service = socket.getservbyport(port, "tcp").upper()
                except OSError:
                    service = "unknown"
            banner = _grab_banner(sock, port, host)
            return PortResult(port=port, service=service, state="open", banner=banner)
    except OSError:
        return None


def scan_ports(host: str, ports: list[int], timeout: float = 0.8, workers: int = 40) -> list[PortResult]:
    """Scan a list of TCP ports concurrently."""
    open_results: list[PortResult] = []
    max_workers = min(workers, max(1, len(ports)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(scan_single_port, host, p, timeout) for p in ports]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res is not None:
                open_results.append(res)
    return sorted(open_results, key=lambda r: r.port)


def detect_outdated_software(
    text_sources: list[tuple[str, str]],
) -> tuple[list[dict[str, str]], list[VulnerabilityFinding]]:
    """Inspect banners, HTTP headers, and HTML snippets for outdated software."""
    detected: list[dict[str, str]] = []
    findings: list[VulnerabilityFinding] = []
    seen_advisories: set[tuple[str, str, str]] = set()

    for source_label, text in text_sources:
        if not text:
            continue
        for advisory in SOFTWARE_ADVISORIES:
            match = advisory.pattern.search(text)
            if not match:
                continue
            version_str = match.group(1)
            key = (advisory.product, version_str)
            if key in seen_advisories:
                continue
            seen_advisories.add(key)

            outdated = is_version_outdated(version_str, advisory.fixed_version)
            detected.append(
                {
                    "product": advisory.product,
                    "version": version_str,
                    "source": source_label,
                    "status": "Outdated" if outdated else "Current",
                }
            )
            if outdated:
                findings.append(
                    VulnerabilityFinding(
                        finding_id=f"SW-{advisory.product.upper().replace(' ', '_')}",
                        category="Outdated Software",
                        title=f"Outdated {advisory.product} ({version_str})",
                        severity=advisory.severity,
                        target=source_label,
                        evidence=f"Detected '{match.group(0)}' (recommended >= {advisory.fixed_version_str}). {advisory.summary}",
                        remediation=advisory.remediation,
                        cves=advisory.cves,
                    )
                )
    return detected, findings


def _fetch_http(url: str, headers: dict[str, str] | None = None, method: str = "GET", timeout: float = 3.0):
    """Perform an HTTP request returning (status_code, response_headers_dict, body_text)."""
    req = Request(url, headers=headers or {}, method=method)
    ctx = ssl._create_unverified_context() if url.startswith("https://") else None
    try:
        with urlopen(req, timeout=timeout, context=ctx) as resp:
            raw_headers = {k: v for k, v in resp.headers.items()}
            # Collect all Set-Cookie headers explicitly
            set_cookies = resp.headers.get_all("Set-Cookie") or []
            body = resp.read(65536).decode("utf-8", errors="replace")
            return resp.status, raw_headers, set_cookies, body
    except HTTPError as err:
        raw_headers = {k: v for k, v in err.headers.items()} if err.headers else {}
        set_cookies = err.headers.get_all("Set-Cookie") if err.headers else []
        body = err.read(16384).decode("utf-8", errors="replace") if err.fp else ""
        err.close()
        return err.code, raw_headers, set_cookies or [], body


def _check_tls(host: str, port: int) -> list[VulnerabilityFinding]:
    """Inspect TLS protocol version and certificate expiry for HTTPS targets."""
    findings: list[VulnerabilityFinding] = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=3.0) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                proto = tls_sock.version() or ""
                if proto in {"TLSv1", "TLSv1.1", "SSLv3"}:
                    findings.append(
                        VulnerabilityFinding(
                            finding_id="TLS-LEGACY-PROTO",
                            category="Weak Cryptography",
                            title=f"Deprecated TLS protocol negotiated ({proto})",
                            severity="High",
                            target=f"{host}:{port}",
                            evidence=f"Server negotiated {proto}.",
                            remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                        )
                    )
    except ssl.SSLCertVerificationError as err:
        findings.append(
            VulnerabilityFinding(
                finding_id="TLS-CERT-UNTRUSTED",
                category="Weak Cryptography",
                title="Untrusted or self-signed TLS certificate",
                severity="Medium",
                target=f"{host}:{port}",
                evidence=str(err),
                remediation="Install a valid certificate issued by a trusted Certificate Authority.",
            )
        )
    except OSError:
        pass
    return findings


def scan_web_application(url: str) -> tuple[list[VulnerabilityFinding], list[tuple[str, str]]]:
    """Audit HTTP response headers, CORS, cookies, dangerous methods, and exposed paths."""
    findings: list[VulnerabilityFinding] = []
    software_sources: list[tuple[str, str]] = []

    parsed = urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"

    if parsed.scheme == "http":
        findings.append(
            VulnerabilityFinding(
                finding_id="WEB-NO-HTTPS",
                category="Weak Configuration",
                title="Unencrypted HTTP transport",
                severity="Medium",
                target=base_url,
                evidence="Target uses plaintext HTTP instead of HTTPS.",
                remediation="Enforce HTTPS with TLS 1.2+/1.3 and enable HTTP Strict-Transport-Security (HSTS).",
            )
        )
    elif parsed.scheme == "https":
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 443
        findings.extend(_check_tls(host, port))

    try:
        status, headers, set_cookies, body = _fetch_http(
            url,
            headers={"Origin": "https://attacker.example", "User-Agent": "Thiranex-VulnScanner/1.0"},
        )
    except (URLError, OSError, http.client.HTTPException) as err:
        findings.append(
            VulnerabilityFinding(
                finding_id="WEB-UNREACHABLE",
                category="Connectivity",
                title="Web target unreachable",
                severity="Info",
                target=url,
                evidence=str(err),
                remediation="Verify the target URL is running and reachable.",
            )
        )
        return findings, software_sources

    lower_headers = {k.lower(): v for k, v in headers.items()}

    # Collect software fingerprints
    if "server" in lower_headers:
        software_sources.append((f"HTTP Server header ({base_url})", lower_headers["server"]))
        if re.search(r"\d+\.\d+", lower_headers["server"]):
            findings.append(
                VulnerabilityFinding(
                    finding_id="WEB-SERVER-DISCLOSURE",
                    category="Information Disclosure",
                    title="Server version banner disclosed in HTTP header",
                    severity="Low",
                    target=url,
                    evidence=f"Server: {lower_headers['server']}",
                    remediation="Strip detailed product versions from the Server response header.",
                )
            )
    if "x-powered-by" in lower_headers:
        software_sources.append((f"X-Powered-By header ({base_url})", lower_headers["x-powered-by"]))
        findings.append(
            VulnerabilityFinding(
                finding_id="WEB-XPOWEREDBY-DISCLOSURE",
                category="Information Disclosure",
                title="Framework/runtime disclosed via X-Powered-By",
                severity="Low",
                target=url,
                evidence=f"X-Powered-By: {lower_headers['x-powered-by']}",
                remediation="Remove the X-Powered-By header from application responses.",
            )
        )
    if body:
        software_sources.append((f"HTML body ({url})", body))

    # Missing security headers
    for header_name, (sev, title, remediation) in REQUIRED_SECURITY_HEADERS.items():
        if header_name.lower() not in lower_headers:
            findings.append(
                VulnerabilityFinding(
                    finding_id=f"WEB-MISSING-{header_name.upper()}",
                    category="Weak Configuration",
                    title=title,
                    severity=sev,
                    target=url,
                    evidence=f"Header '{header_name}' absent in HTTP {status} response.",
                    remediation=remediation,
                )
            )

    if parsed.scheme == "https" and "strict-transport-security" not in lower_headers:
        findings.append(
            VulnerabilityFinding(
                finding_id="WEB-MISSING-HSTS",
                category="Weak Configuration",
                title="Missing Strict-Transport-Security (HSTS) header",
                severity="Medium",
                target=url,
                evidence="HTTPS response lacks Strict-Transport-Security.",
                remediation="Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
            )
        )

    # Permissive CORS
    acao = lower_headers.get("access-control-allow-origin", "")
    acac = lower_headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" or acao == "https://attacker.example":
        sev = "High" if acac == "true" or acao == "https://attacker.example" else "Medium"
        findings.append(
            VulnerabilityFinding(
                finding_id="WEB-PERMISSIVE-CORS",
                category="Weak Configuration",
                title="Overly permissive CORS policy",
                severity=sev,
                target=url,
                evidence=f"Access-Control-Allow-Origin: {acao} (Allow-Credentials: {acac or 'unset'})",
                remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
            )
        )

    # Cookie flags
    for cookie in set_cookies:
        cookie_name = cookie.split("=", 1)[0].strip()
        cookie_l = cookie.lower()
        missing_flags: list[str] = []
        if "httponly" not in cookie_l:
            missing_flags.append("HttpOnly")
        if "samesite" not in cookie_l:
            missing_flags.append("SameSite")
        if parsed.scheme == "https" and "secure" not in cookie_l:
            missing_flags.append("Secure")
        if missing_flags:
            findings.append(
                VulnerabilityFinding(
                    finding_id=f"WEB-INSECURE-COOKIE-{cookie_name.upper()}",
                    category="Weak Configuration",
                    title=f"Cookie '{cookie_name}' missing security attributes",
                    severity="Medium",
                    target=url,
                    evidence=f"Set-Cookie '{cookie}' lacks: {', '.join(missing_flags)}.",
                    remediation="Set HttpOnly, Secure (over HTTPS), and SameSite=Lax/Strict on session cookies.",
                )
            )

    # Directory listing check on root and /uploads/
    for dir_path in ("", "/uploads/"):
        try:
            dir_url = base_url + dir_path if dir_path else url
            d_status, _, _, d_body = _fetch_http(dir_url)
            if d_status == 200 and re.search(r"<title>\s*Index of\s+/|<h1>\s*Index of\s+/", d_body, re.IGNORECASE):
                findings.append(
                    VulnerabilityFinding(
                        finding_id=f"WEB-DIR-LISTING-{dir_path or 'ROOT'}",
                        category="Weak Configuration",
                        title=f"Directory listing enabled on {dir_path or '/'}",
                        severity="Medium",
                        target=dir_url,
                        evidence="Response contains 'Index of /' directory index.",
                        remediation="Disable directory auto-indexing ('Options -Indexes' in Apache or 'autoindex off' in nginx).",
                    )
                )
        except (URLError, OSError, http.client.HTTPException):
            pass

    # Dangerous HTTP methods via OPTIONS
    try:
        opt_status, opt_headers, _, _ = _fetch_http(base_url + "/", method="OPTIONS")
        allow_hdr = {k.lower(): v for k, v in opt_headers.items()}.get("allow", "")
        risky_methods = [m for m in ("TRACE", "PUT", "DELETE") if re.search(rf"\b{m}\b", allow_hdr, re.IGNORECASE)]
        if opt_status < 400 and risky_methods:
            findings.append(
                VulnerabilityFinding(
                    finding_id="WEB-RISKY-METHODS",
                    category="Weak Configuration",
                    title=f"Potentially dangerous HTTP methods enabled ({', '.join(risky_methods)})",
                    severity="Medium",
                    target=base_url,
                    evidence=f"OPTIONS returned Allow: {allow_hdr}",
                    remediation="Disable TRACE and unnecessary WebDAV/state-changing HTTP methods on public endpoints.",
                )
            )
    except (URLError, OSError, http.client.HTTPException):
        pass

    # Soft-404 baseline to avoid false positives on catch-all routes
    baseline_len = -1
    try:
        b_status, _, _, b_body = _fetch_http(base_url + "/__nonexistent_probe_9a7c3f__")
        if b_status == 200:
            baseline_len = len(b_body.strip())
    except (URLError, OSError, http.client.HTTPException):
        pass

    # Exposed sensitive endpoints
    for path, sev, title, remediation in SENSITIVE_PATHS:
        probe_url = base_url + path
        try:
            p_status, _, _, p_body = _fetch_http(probe_url)
            if p_status == 200:
                if baseline_len >= 0 and abs(len(p_body.strip()) - baseline_len) < 25:
                    continue
                snippet = p_body.strip().replace("\n", " ")[:100]
                findings.append(
                    VulnerabilityFinding(
                        finding_id=f"WEB-EXPOSED-{path.strip('/').replace('/', '_').replace('.', '').upper()}",
                        category="Exposed Sensitive Resource",
                        title=title,
                        severity=sev,
                        target=probe_url,
                        evidence=f"HTTP 200 returned ({len(p_body)} bytes). Snippet: {snippet!r}",
                        remediation=remediation,
                    )
                )
        except (URLError, OSError, http.client.HTTPException):
            pass

    return findings, software_sources


def run_scan(
    host: str,
    ports: list[int] | None = None,
    url: str | None = None,
    timeout: float = 0.8,
) -> ScanReport:
    """Execute full port, software version, and web configuration scan."""
    started = datetime.now(timezone.utc)
    port_list = ports if ports is not None else sorted(COMMON_PORTS.keys())

    open_ports = scan_ports(host, port_list, timeout=timeout)
    findings: list[VulnerabilityFinding] = []
    software_sources: list[tuple[str, str]] = []

    for p in open_ports:
        if p.banner:
            software_sources.append((f"{host}:{p.port} ({p.service} banner)", p.banner))
        if p.port in RISKY_PORT_PROFILES:
            sev, title, remediation = RISKY_PORT_PROFILES[p.port]
            findings.append(
                VulnerabilityFinding(
                    finding_id=f"NET-PORT-{p.port}",
                    category="Open Risky Port",
                    title=f"{title} (Port {p.port}/{p.service})",
                    severity=sev,
                    target=f"{host}:{p.port}",
                    evidence=f"TCP port {p.port} is open" + (f" with banner: {p.banner}" if p.banner else "."),
                    remediation=remediation,
                )
            )

    if url:
        web_findings, web_sources = scan_web_application(url)
        findings.extend(web_findings)
        software_sources.extend(web_sources)

    detected_software, sw_findings = detect_outdated_software(software_sources)
    findings.extend(sw_findings)

    # Sort findings by severity then title
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.title))

    counts = {sev: 0 for sev in SEVERITY_ORDER}
    raw_penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        raw_penalty += SEVERITY_WEIGHTS.get(f.severity, 0)

    risk_score = min(100, raw_penalty)
    if risk_score >= 70:
        grade = "F"
    elif risk_score >= 50:
        grade = "D"
    elif risk_score >= 30:
        grade = "C"
    elif risk_score >= 12:
        grade = "B"
    else:
        grade = "A"

    duration = (datetime.now(timezone.utc) - started).total_seconds()
    return ScanReport(
        target_host=host,
        target_url=url,
        started_at=started.isoformat(),
        duration_seconds=round(duration, 3),
        open_ports=open_ports,
        findings=findings,
        detected_software=detected_software,
        scanned_port_count=len(port_list),
        risk_score=risk_score,
        risk_grade=grade,
        severity_counts=counts,
    )
