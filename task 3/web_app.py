"""Local HTTP server and JSON API for the Phishing Email Detection Web UI."""

from __future__ import annotations

import argparse
import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from predictor import MODEL_PATH, SAMPLE_EMAILS, PhishingPredictor, get_evaluation_report

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
ARTIFACTS_DIR = BASE_DIR / "artifacts"
ALLOWED_ARTIFACT_IMAGES = {"confusion_matrix.png", "feature_importance.png"}


class PhishingWebHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving the dashboard, artifacts, and prediction API."""

    predictor: PhishingPredictor = PhishingPredictor(MODEL_PATH)

    def log_message(self, format: str, *args: object) -> None:
        print(f"[web] {self.address_string()} - {format % args}")

    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, file_path: Path, content_type: str) -> None:
        if not file_path.exists():
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return
        body = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON payload must be an object")
        return data

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in {"/", "/index.html"}:
            self._send_file(STATIC_DIR / "index.html", "text/html; charset=utf-8")
            return

        if parsed.path.startswith("/artifacts/"):
            filename = parsed.path.removeprefix("/artifacts/")
            if filename in ALLOWED_ARTIFACT_IMAGES:
                self._send_file(ARTIFACTS_DIR / filename, "image/png")
                return
            self.send_error(HTTPStatus.NOT_FOUND, "Artifact not found")
            return

        if parsed.path == "/api/metrics":
            report = get_evaluation_report()
            if report is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "Evaluation report not found. Run train.py first."},
                )
                return
            self._send_json(HTTPStatus.OK, report)
            return

        if parsed.path == "/api/samples":
            samples = [{"id": key, **value} for key, value in SAMPLE_EMAILS.items()]
            self._send_json(HTTPStatus.OK, {"samples": samples})
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Endpoint not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/predict":
            self.send_error(HTTPStatus.NOT_FOUND, "Endpoint not found")
            return

        try:
            payload = self._read_json_body()
        except (ValueError, UnicodeDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return

        subject = str(payload.get("subject") or "")
        sender = str(payload.get("sender") or "")
        body = str(payload.get("body") or "")

        if not (subject.strip() or sender.strip() or body.strip()):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Provide at least an email subject, sender, or body to analyze."},
            )
            return

        try:
            result = self.predictor.predict(subject=subject, sender=sender, body=body)
        except FileNotFoundError as exc:
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            return

        self._send_json(
            HTTPStatus.OK,
            {
                "input": {"subject": subject, "sender": sender, "body": body},
                "prediction": result,
            },
        )


def create_server(
    host: str = "127.0.0.1", port: int = 8003, model_path: Path | str | None = None
) -> ThreadingHTTPServer:
    """Create and configure the ThreadingHTTPServer instance."""
    if model_path is not None:
        PhishingWebHandler.predictor = PhishingPredictor(model_path)
    return ThreadingHTTPServer((host, port), PhishingWebHandler)


def run_server(host: str = "127.0.0.1", port: int = 8003) -> None:
    server = create_server(host=host, port=port)
    print(f"Phishing Email Detector running at http://{host}:{port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Phishing Email Detection Web UI")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8003, help="Bind port (default: 8003)")
    args = parser.parse_args()
    run_server(host=args.host, port=args.port)
