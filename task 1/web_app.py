"""Local HTTP server and JSON API for the Password Strength Analyzer Web UI."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from analyzer import analyze_password
from storage import PasswordHistoryStore
from suggester import suggest_alternatives

STATIC_DIR = Path(__file__).resolve().parent / "static"


class PasswordAnalyzerHandler(BaseHTTPRequestHandler):
    store: PasswordHistoryStore = PasswordHistoryStore()

    def log_message(self, format: str, *args: object) -> None:
        # Clean concise server logs
        print(f"[web] {self.address_string()} - {format % args}")

    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, file_path: Path) -> None:
        if not file_path.exists():
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return
        body = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in {"/", "/index.html"}:
            self._send_html(STATIC_DIR / "index.html")
            return

        if parsed.path == "/api/suggest":
            suggestions = [
                {
                    "label": s.label,
                    "password": s.password,
                    "description": s.description,
                    "score": s.analysis.score,
                    "strength": s.analysis.strength,
                    "entropy_bits": s.analysis.entropy_bits,
                }
                for s in suggest_alternatives()
            ]
            self._send_json(HTTPStatus.OK, {"suggestions": suggestions})
            return

        if parsed.path == "/api/history":
            qs = parse_qs(parsed.query)
            username = (qs.get("user") or ["default"])[0].strip() or "default"
            entries = [asdict(e) for e in self.store.list_history(username=username)]
            self._send_json(HTTPStatus.OK, {"username": username, "entries": entries})
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Endpoint not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        try:
            payload = self._read_json_body()
        except (ValueError, UnicodeDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return

        username = str(payload.get("username") or "default").strip() or "default"
        password = str(payload.get("password") or "")

        if parsed.path == "/api/analyze":
            analysis = analyze_password(password)
            reused, reused_at = self.store.is_reused(password, username=username)
            suggestions = [
                {
                    "label": s.label,
                    "password": s.password,
                    "description": s.description,
                    "score": s.analysis.score,
                    "strength": s.analysis.strength,
                    "entropy_bits": s.analysis.entropy_bits,
                }
                for s in suggest_alternatives(password)
            ]
            self._send_json(
                HTTPStatus.OK,
                {
                    "analysis": asdict(analysis),
                    "reuse": {"is_reused": reused, "used_at": reused_at, "username": username},
                    "suggestions": suggestions,
                },
            )
            return

        if parsed.path == "/api/save":
            try:
                entry = self.store.save_password(password, username=username)
            except ValueError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.CREATED, {"saved": asdict(entry)})
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Endpoint not found")

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/history":
            qs = parse_qs(parsed.query)
            username = (qs.get("user") or ["default"])[0].strip() or "default"
            deleted = self.store.clear_history(username=username)
            self._send_json(HTTPStatus.OK, {"username": username, "deleted": deleted})
            return
        self.send_error(HTTPStatus.NOT_FOUND, "Endpoint not found")


def run_server(host: str = "127.0.0.1", port: int = 8000, db_path: str | None = None) -> None:
    if db_path:
        PasswordAnalyzerHandler.store = PasswordHistoryStore(db_path)
    server = ThreadingHTTPServer((host, port), PasswordAnalyzerHandler)
    print(f"Password Strength Analyzer running at http://{host}:{port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Password Strength Analyzer Web UI")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    parser.add_argument("--db", default=None, help="Optional SQLite database path")
    args = parser.parse_args()
    run_server(host=args.host, port=args.port, db_path=args.db)
