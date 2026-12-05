"""Command-line interface for the Task 2 Vulnerability Scanner."""

from __future__ import annotations

import argparse
from pathlib import Path
from urllib.parse import urlparse

from demo_target import DemoTargetCluster
from reporter import format_terminal_summary, save_reports
from scanner import parse_ports, run_scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Task 2 — Network Port, Outdated Software, and Web Configuration Vulnerability Scanner"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Target hostname or IP (default: 127.0.0.1)")
    parser.add_argument("--ports", default=None, help="Ports or ranges, e.g. '21,22,80,8000-8090'")
    parser.add_argument("--url", default=None, help="Target web application URL, e.g. 'http://127.0.0.1:8080'")
    parser.add_argument("--timeout", type=float, default=0.8, help="Socket timeout in seconds (default: 0.8)")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Start an ephemeral loopback-only intentionally vulnerable target and scan it",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Base file path (without extension) to save JSON/Markdown/HTML reports",
    )
    parser.add_argument(
        "--format",
        choices=("all", "json", "md", "html"),
        default="all",
        help="Report output format when --output is set (default: all)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        with DemoTargetCluster() as demo:
            report = run_scan(
                host="127.0.0.1",
                ports=demo.ports,
                url=demo.http_url,
                timeout=args.timeout,
            )
    else:
        url = args.url
        host = args.host
        if url and args.host == "127.0.0.1":
            parsed = urlparse(url)
            if parsed.hostname:
                host = parsed.hostname
        ports = parse_ports(args.ports)
        if url:
            parsed = urlparse(url)
            url_port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if url_port not in ports:
                ports = sorted(set(ports) | {url_port})
        report = run_scan(host=host, ports=ports, url=url, timeout=args.timeout)

    print(format_terminal_summary(report))

    if args.output:
        written = save_reports(report, Path(args.output), fmt=args.format)
        print("\nSaved report files:")
        for p in written:
            print(f"  - {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
