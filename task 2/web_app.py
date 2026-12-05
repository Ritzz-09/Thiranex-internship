"""Local HTTP server and JSON API for the Task 2 Vulnerability Scanner Web UI."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from demo_target import DemoTargetCluster
from reporter import save_reports, to_html, to_json, to_markdown
from scanner import ScanReport, parse_ports, run_scan

STATIC_DIR = Path(__file__).resolve().parent / "static"
REPORTS_DIR = Path(__file__).resolve().parent / "reports"
LAST_REPORT: ScanReport | None = None


class ScannerWebHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        print(f"[task2-web] {self.address_string()} - {format % args}")

    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, status: int, content: str, content_type: str, filename: str | None = None) -> None:
        body = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in {"/", "/index.html"}:
            html_file = STATIC_DIR / "index.html"
            if not html_file.exists():
                self.send_error(HTTPStatus.NOT_FOUND, "UI file not found")
                return
            body = html_file.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/api/report/export":
            if LAST_REPORT is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No scan has been run yet."})
                return
            fmt = "md"
            if "fmt=json" in parsed.query:
                fmt = "json"
            elif "fmt=html" in parsed.query:
                fmt = "html"
            inline = "inline=1" in parsed.query
            if fmt == "json":
                self._send_text(HTTPStatus.OK, to_json(LAST_REPORT), "application/json", None if inline else "vulnerability_report.json")
            elif fmt == "html":
                self._send_text(HTTPStatus.OK, to_html(LAST_REPORT), "text/html", None if inline else "vulnerability_report.html")
            else:
                self._send_text(HTTPStatus.OK, to_markdown(LAST_REPORT), "text/markdown", None if inline else "vulnerability_report.md")
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Not found")

    def do_POST(self) -> None:
        global LAST_REPORT
        parsed = urlparse(self.path)
        try:
            payload = self._read_json()
        except json.JSONDecodeError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON payload"})
            return

        if parsed.path == "/api/demo-scan":
            with DemoTargetCluster() as demo:
                report = run_scan(host="127.0.0.1", ports=demo.ports, url=demo.http_url, timeout=0.8)
            LAST_REPORT = report
            save_reports(report, REPORTS_DIR / "latest_demo_scan", fmt="all")
            self._send_json(HTTPStatus.OK, asdict(report))
            return

        if parsed.path == "/api/scan":
            host = str(payload.get("host") or "127.0.0.1").strip()
            url_raw = str(payload.get("url") or "").strip()
            url = url_raw if url_raw else None
            ports_raw = str(payload.get("ports") or "").strip()
            try:
                ports = parse_ports(ports_raw) if ports_raw else parse_ports(None)
                if url:
                    u_parsed = urlparse(url)
                    if u_parsed.scheme not in {"http", "https"}:
                        raise ValueError("URL must start with http:// or https://")
                    if u_parsed.hostname and host == "127.0.0.1":
                        host = u_parsed.hostname
                    u_port = u_parsed.port or (443 if u_parsed.scheme == "https" else 80)
                    if u_port not in ports:
                        ports = sorted(set(ports) | {u_port})
            except ValueError as err:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(err)})
                return

            report = run_scan(host=host, ports=ports, url=url, timeout=0.7)
            LAST_REPORT = report
            self._send_json(HTTPStatus.OK, asdict(report))
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Endpoint not found")


def run_server(host: str = "127.0.0.1", port: int = 8002) -> None:
    server = ThreadingHTTPServer((host, port), ScannerWebHandler)
    print(f"Vulnerability Scanner Web UI running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Vulnerability Scanner Web UI")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8002)
    args = parser.parse_args()
    run_server(args.host, args.port)
