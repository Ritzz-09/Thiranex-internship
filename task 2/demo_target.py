"""Safe loopback-only mock vulnerable target for local testing and demonstrations."""

from __future__ import annotations

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _VulnerableHTTPHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"
    sys_version = "(Unix)"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(self, code: int, body: str, content_type: str = "text/html; charset=utf-8") -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Set-Cookie", "PHPSESSID=demo_session_token_12345; Path=/")
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self) -> None:
        self.send_response(200)
        self.send_header("Allow", "GET, POST, OPTIONS, TRACE, PUT")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        if self.path == "/":
            self._send(
                200,
                "<html><head><title>Legacy Demo App</title>"
                "<script src='/assets/jquery-2.2.4.min.js'></script></head>"
                "<body><h1>Welcome to Demo Portal</h1></body></html>",
            )
        elif self.path == "/.env":
            self._send(200, "DB_USER=root\nDB_PASS=demo_secret_not_real\nAPP_DEBUG=true\n", "text/plain")
        elif self.path == "/.git/HEAD":
            self._send(200, "ref: refs/heads/main\n", "text/plain")
        elif self.path == "/admin":
            self._send(200, "<html><body><h1>Admin Console (Unauthenticated Demo)</h1></body></html>")
        elif self.path == "/uploads/":
            self._send(200, "<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1></body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")


class _BannerServer:
    """Minimal TCP socket server returning an outdated service banner on connect."""

    def __init__(self, banner: bytes) -> None:
        self.banner = banner
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    conn.sendall(self.banner)
                except OSError:
                    pass

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


class DemoTargetCluster:
    """Context manager spinning up safe loopback-only demo services."""

    def __init__(self) -> None:
        self.http_server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnerableHTTPHandler)
        self.http_port = self.http_server.server_address[1]
        self._http_thread = threading.Thread(target=self.http_server.serve_forever, daemon=True)
        self.ssh_mock = _BannerServer(b"SSH-2.0-OpenSSH_7.4p1 Ubuntu-10\r\n")
        self.ftp_mock = _BannerServer(b"220 (vsFTPd 2.3.4)\r\n")

    @property
    def http_url(self) -> str:
        return f"http://127.0.0.1:{self.http_port}"

    @property
    def ports(self) -> list[int]:
        return sorted([self.http_port, self.ssh_mock.port, self.ftp_mock.port])

    def __enter__(self) -> "DemoTargetCluster":
        self._http_thread.start()
        self.ssh_mock.start()
        self.ftp_mock.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.http_server.shutdown()
        self.http_server.server_close()
        self.ssh_mock.stop()
        self.ftp_mock.stop()
