"""Vulnerability report generators (JSON, Markdown, HTML, and terminal summary)."""

from __future__ import annotations

import html
import json
from dataclasses import asdict
from pathlib import Path

from scanner import ScanReport


def report_to_dict(report: ScanReport) -> dict[str, object]:
    """Convert a ScanReport dataclass tree to a JSON-serializable dictionary."""
    return asdict(report)


def to_json(report: ScanReport) -> str:
    """Render ScanReport as pretty-printed JSON."""
    return json.dumps(report_to_dict(report), indent=2)


def to_markdown(report: ScanReport) -> str:
    """Render ScanReport as a structured Markdown vulnerability assessment report."""
    lines: list[str] = [
        f"# Vulnerability Assessment Report — `{report.target_host}`",
        "",
        f"- **Target Host**: `{report.target_host}`",
        f"- **Target Web URL**: `{report.target_url or 'N/A'}`",
        f"- **Scan Timestamp (UTC)**: `{report.started_at}`",
        f"- **Duration**: `{report.duration_seconds}s` ({report.scanned_port_count} ports scanned)",
        f"- **Risk Score / Grade**: **{report.risk_score}/100 (Grade {report.risk_grade})**",
        "",
        "## Severity Breakdown",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "| :---: | :---: | :---: | :---: | :---: | :---: |",
        (
            f"| {report.severity_counts.get('Critical', 0)} "
            f"| {report.severity_counts.get('High', 0)} "
            f"| {report.severity_counts.get('Medium', 0)} "
            f"| {report.severity_counts.get('Low', 0)} "
            f"| {report.severity_counts.get('Info', 0)} "
            f"| {len(report.findings)} |"
        ),
        "",
        "## Open Ports & Service Banners",
        "",
    ]

    if report.open_ports:
        lines.extend(["| Port | Service | State | Banner |", "| :---: | :--- | :---: | :--- |"])
        for p in report.open_ports:
            banner = p.banner.replace("|", "\\|") if p.banner else "—"
            lines.append(f"| `{p.port}/tcp` | {p.service} | {p.state} | `{banner}` |")
    else:
        lines.append("_No open ports discovered in the scanned range._")

    lines.extend(["", "## Detected Software Versions", ""])
    if report.detected_software:
        lines.extend(["| Product | Version | Status | Source |", "| :--- | :--- | :---: | :--- |"])
        for sw in report.detected_software:
            lines.append(f"| {sw['product']} | `{sw['version']}` | **{sw['status']}** | {sw['source']} |")
    else:
        lines.append("_No software version signatures detected._")

    lines.extend(["", "## Vulnerability Findings & Remediation", ""])
    if not report.findings:
        lines.append("_No vulnerabilities detected._")
    else:
        for idx, f in enumerate(report.findings, start=1):
            cve_str = f" ({', '.join(f.cves)})" if f.cves else ""
            lines.extend(
                [
                    f"### {idx}. [{f.severity.upper()}] {f.title}{cve_str}",
                    f"- **Category**: {f.category} (`{f.finding_id}`)",
                    f"- **Target**: `{f.target}`",
                    f"- **Evidence**: {f.evidence}",
                    f"- **Remediation**: {f.remediation}",
                    "",
                ]
            )

    return "\n".join(lines).rstrip() + "\n"


def to_html(report: ScanReport) -> str:
    """Render ScanReport as a standalone HTML vulnerability report."""
    sev_colors = {
        "Critical": "#ef4444",
        "High": "#f97316",
        "Medium": "#eab308",
        "Low": "#38bdf8",
        "Info": "#94a3b8",
    }

    port_rows = "".join(
        f"<tr><td><code>{p.port}/tcp</code></td><td>{html.escape(p.service)}</td>"
        f"<td>{html.escape(p.state)}</td><td><code>{html.escape(p.banner or '—')}</code></td></tr>"
        for p in report.open_ports
    ) or "<tr><td colspan='4'>No open ports found.</td></tr>"

    sw_rows = "".join(
        f"<tr><td>{html.escape(sw['product'])}</td><td><code>{html.escape(sw['version'])}</code></td>"
        f"<td><span class='pill {'bad' if sw['status'] == 'Outdated' else 'good'}'>{html.escape(sw['status'])}</span></td>"
        f"<td>{html.escape(sw['source'])}</td></tr>"
        for sw in report.detected_software
    ) or "<tr><td colspan='4'>No software versions detected.</td></tr>"

    finding_cards = []
    for f in report.findings:
        color = sev_colors.get(f.severity, "#94a3b8")
        cves = f" <span class='cves'>{html.escape(', '.join(f.cves))}</span>" if f.cves else ""
        finding_cards.append(
            f"<div class='finding' style='border-left:4px solid {color}'>"
            f"<div class='finding-head'><span class='sev' style='background:{color}22;color:{color};border:1px solid {color}55'>{html.escape(f.severity)}</span>"
            f"<strong>{html.escape(f.title)}</strong>{cves}</div>"
            f"<p class='meta'>{html.escape(f.category)} &middot; <code>{html.escape(f.target)}</code></p>"
            f"<p><strong>Evidence:</strong> {html.escape(f.evidence)}</p>"
            f"<p><strong>Remediation:</strong> {html.escape(f.remediation)}</p>"
            f"</div>"
        )
    findings_html = "".join(finding_cards) or "<p>No vulnerabilities found.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Vulnerability Report - {html.escape(report.target_host)}</title>
  <style>
    body {{ font-family: Inter, system-ui, sans-serif; background:#0f172a; color:#f1f5f9; margin:0; padding:32px; }}
    .wrap {{ max-width:980px; margin:0 auto; }}
    .card {{ background:#1e293b; border:1px solid #334155; border-radius:12px; padding:20px; margin-bottom:20px; }}
    h1, h2 {{ margin-top:0; }}
    table {{ width:100%; border-collapse:collapse; font-size:0.92rem; }}
    th, td {{ text-align:left; padding:10px; border-bottom:1px solid #334155; }}
    th {{ color:#94a3b8; font-weight:600; }}
    code {{ background:#0b1220; padding:2px 6px; border-radius:5px; color:#7dd3fc; }}
    .stats {{ display:grid; grid-template-columns:repeat(6,1fr); gap:10px; margin-top:14px; }}
    .stat {{ background:#0b1220; padding:12px; border-radius:10px; text-align:center; border:1px solid #334155; }}
    .stat strong {{ display:block; font-size:1.3rem; }}
    .finding {{ background:#0b1220; border:1px solid #334155; border-radius:10px; padding:14px 16px; margin-bottom:12px; }}
    .finding-head {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
    .sev {{ padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:700; text-transform:uppercase; }}
    .cves {{ color:#fca5a5; font-size:0.85rem; }}
    .meta {{ color:#94a3b8; font-size:0.85rem; margin:6px 0; }}
    .pill {{ padding:2px 8px; border-radius:999px; font-size:0.78rem; font-weight:600; }}
    .pill.bad {{ background:#ef444422; color:#fca5a5; }}
    .pill.good {{ background:#22c55e22; color:#86efac; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>Vulnerability Assessment Report</h1>
      <p><strong>Host:</strong> <code>{html.escape(report.target_host)}</code> &middot;
         <strong>URL:</strong> <code>{html.escape(report.target_url or 'N/A')}</code> &middot;
         <strong>Scanned:</strong> {html.escape(report.started_at)} ({report.duration_seconds}s)</p>
      <div class="stats">
        <div class="stat"><span>Grade</span><strong>{html.escape(report.risk_grade)} ({report.risk_score})</strong></div>
        <div class="stat"><span>Critical</span><strong>{report.severity_counts.get('Critical', 0)}</strong></div>
        <div class="stat"><span>High</span><strong>{report.severity_counts.get('High', 0)}</strong></div>
        <div class="stat"><span>Medium</span><strong>{report.severity_counts.get('Medium', 0)}</strong></div>
        <div class="stat"><span>Low</span><strong>{report.severity_counts.get('Low', 0)}</strong></div>
        <div class="stat"><span>Open Ports</span><strong>{len(report.open_ports)}</strong></div>
      </div>
    </div>
    <div class="card">
      <h2>Open Ports &amp; Banners</h2>
      <table><thead><tr><th>Port</th><th>Service</th><th>State</th><th>Banner</th></tr></thead><tbody>{port_rows}</tbody></table>
    </div>
    <div class="card">
      <h2>Detected Software Versions</h2>
      <table><thead><tr><th>Product</th><th>Version</th><th>Status</th><th>Source</th></tr></thead><tbody>{sw_rows}</tbody></table>
    </div>
    <div class="card">
      <h2>Vulnerability Findings ({len(report.findings)})</h2>
      {findings_html}
    </div>
  </div>
</body>
</html>
"""


def save_reports(report: ScanReport, base_path: Path, fmt: str = "all") -> list[Path]:
    """Save report files (.json, .md, .html) at base_path (without extension)."""
    base_path.parent.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    formats = ["json", "md", "html"] if fmt == "all" else [fmt]
    for ext in formats:
        out_path = base_path.with_suffix(f".{ext}")
        if ext == "json":
            out_path.write_text(to_json(report), encoding="utf-8")
        elif ext == "md":
            out_path.write_text(to_markdown(report), encoding="utf-8")
        elif ext == "html":
            out_path.write_text(to_html(report), encoding="utf-8")
        else:
            raise ValueError(f"Unsupported format: {ext}")
        written.append(out_path)
    return written


def format_terminal_summary(report: ScanReport) -> str:
    """Format a concise human-readable terminal report."""
    lines = [
        "=" * 68,
        f"VULNERABILITY SCAN REPORT | Host: {report.target_host} | Grade: {report.risk_grade} ({report.risk_score}/100)",
        f"URL: {report.target_url or 'N/A'} | Ports scanned: {report.scanned_port_count} | Duration: {report.duration_seconds}s",
        "=" * 68,
        f"Severity Counts -> Critical: {report.severity_counts.get('Critical', 0)}, "
        f"High: {report.severity_counts.get('High', 0)}, "
        f"Medium: {report.severity_counts.get('Medium', 0)}, "
        f"Low: {report.severity_counts.get('Low', 0)}, "
        f"Info: {report.severity_counts.get('Info', 0)}",
        "",
        "Open Ports:",
    ]
    if report.open_ports:
        for p in report.open_ports:
            lines.append(f"  - {p.port}/tcp ({p.service}) : {p.banner or 'No banner'}")
    else:
        lines.append("  - None")

    lines.append("\nTop Findings:")
    if report.findings:
        for f in report.findings:
            cves = f" [{', '.join(f.cves)}]" if f.cves else ""
            lines.append(f"  [{f.severity.upper():8}] {f.title}{cves}")
            lines.append(f"             Target: {f.target}")
            lines.append(f"             Evidence: {f.evidence}")
            lines.append(f"             Fix: {f.remediation}")
    else:
        lines.append("  - No vulnerabilities detected.")
    lines.append("=" * 68)
    return "\n".join(lines)
