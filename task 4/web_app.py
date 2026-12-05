"""Local HTTP server and JSON API for the Secure Login & 2FA System."""

from __future__ import annotations

import argparse
import json
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from db import AuthDatabase, DEFAULT_DB_PATH, SessionRecord, UserRecord
from qr_svg import generate_qr_svg
from security import (
    constant_time_equals,
    generate_totp_secret,
    get_totp_uri,
    hash_password,
    mask_password_hash,
    verify_password,
    verify_totp_code,
)
from validation import (
    ValidationError,
    detect_sqli_patterns,
    validate_email,
    validate_hash_algo,
    validate_password,
    validate_totp_code,
    validate_username,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
SESSION_COOKIE_NAME = "thiranex_session"
MAX_BODY_BYTES = 65536

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


def _public_user_dict(user: UserRecord) -> dict[str, object]:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "hash_algo": user.hash_algo,
        "hash_prefix": mask_password_hash(user.password_hash),
        "totp_enabled": user.totp_enabled,
        "created_at": user.created_at,
    }


def _public_session_dict(session: SessionRecord) -> dict[str, object]:
    return {
        "token_hash_prefix": session.token_hash[:16] + "...",
        "expires_at": session.expires_at,
        "created_at": session.created_at,
        "user_agent": session.user_agent,
    }


class SecureAuthHandler(BaseHTTPRequestHandler):
    """HTTP request handler enforcing cookie flags, CSP, CSRF, and strict input validation."""

    db: AuthDatabase  # Attached by create_server / subclass

    def log_message(self, format: str, *args: object) -> None:
        print(f"[auth-web] {self.address_string()} - {format % args}")

    def _send_security_headers(self) -> None:
        self.send_header("Content-Security-Policy", CSP_POLICY)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _build_session_cookie(self, token_value: str, max_age: int) -> str:
        return (
            f"{SESSION_COOKIE_NAME}={token_value}; "
            f"HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}"
        )

    def _send_json(
        self,
        status: int,
        payload: object,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        if extra_headers:
            for name, val in extra_headers:
                self.send_header(name, val)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, file_path: Path) -> None:
        if not file_path.exists():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Static UI file not found."})
            return
        body = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, object]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise ValueError("Request body too large")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "unknown"

    def _extract_session_token(self) -> str:
        cookie_header = self.headers.get("Cookie", "")
        if not cookie_header:
            return ""
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header)
        except Exception:
            return ""
        morsel = cookie.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel else ""

    def _require_session(self) -> tuple[str, SessionRecord, UserRecord] | None:
        raw_token = self._extract_session_token()
        if not raw_token:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required."})
            return None
        resolved = self.db.get_session_with_user(raw_token)
        if resolved is None:
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Session is invalid or expired."},
                extra_headers=[("Set-Cookie", self._build_session_cookie("", 0))],
            )
            return None
        session, user = resolved
        return raw_token, session, user

    def _require_csrf(
        self,
        session: SessionRecord,
        user: UserRecord,
        payload: dict[str, object],
    ) -> bool:
        provided = self.headers.get("X-CSRF-Token")
        if not provided and isinstance(payload.get("csrf_token"), str):
            provided = str(payload.get("csrf_token"))
        if not provided or not constant_time_equals(session.csrf_token, provided):
            self.db.log_event(
                "csrf_rejected",
                username=user.username,
                ip_address=self._client_ip(),
                details=f"Blocked state-changing request to {self.path} due to missing/invalid CSRF token.",
                severity="warning",
            )
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid or missing CSRF token."})
            return False
        return True

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in {"/", "/index.html"}:
            self._send_html(STATIC_DIR / "index.html")
            return

        if parsed.path == "/api/me":
            ctx = self._require_session()
            if ctx is None:
                return
            _, session, user = ctx
            self._send_json(
                HTTPStatus.OK,
                {
                    "authenticated": True,
                    "user": _public_user_dict(user),
                    "session": _public_session_dict(session),
                    "csrf_token": session.csrf_token,
                },
            )
            return

        if parsed.path == "/api/security-inspect":
            raw_token = self._extract_session_token()
            resolved = self.db.get_session_with_user(raw_token) if raw_token else None
            session = resolved[0] if resolved else None
            user = resolved[1] if resolved else None
            snapshot = self.db.inspect_security_state(
                current_session=session,
                current_user=user,
            )
            self._send_json(HTTPStatus.OK, snapshot)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        try:
            payload = self._read_json_body()
        except (ValueError, UnicodeDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON request: {exc}"})
            return

        if parsed.path == "/api/register":
            self._handle_register(payload)
            return
        if parsed.path == "/api/login":
            self._handle_login(payload)
            return
        if parsed.path == "/api/login/2fa":
            self._handle_login_2fa(payload)
            return
        if parsed.path == "/api/logout":
            self._handle_logout(payload)
            return
        if parsed.path == "/api/2fa/setup":
            self._handle_2fa_setup(payload)
            return
        if parsed.path == "/api/2fa/enable":
            self._handle_2fa_enable(payload)
            return
        if parsed.path == "/api/2fa/disable":
            self._handle_2fa_disable(payload)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def _handle_register(self, payload: dict[str, object]) -> None:
        raw_username = payload.get("username")
        raw_email = payload.get("email")
        raw_password = payload.get("password")
        raw_algo = payload.get("hash_algo", "argon2id")

        sqli_hits = detect_sqli_patterns(raw_username) + detect_sqli_patterns(raw_email)
        try:
            hash_algo = validate_hash_algo(raw_algo)
            username = validate_username(raw_username)
            email = validate_email(raw_email)
            password = validate_password(raw_password, hash_algo=hash_algo)
        except ValidationError as exc:
            if sqli_hits:
                self.db.log_event(
                    "sqli_attempt_blocked",
                    username=str(raw_username)[:64] if raw_username else None,
                    ip_address=self._client_ip(),
                    details=f"Allowlist blocked SQLi pattern ({', '.join(sqli_hits[:3])}) during registration.",
                    severity="warning",
                )
            else:
                self.db.log_event(
                    "register_rejected",
                    username=str(raw_username)[:64] if raw_username else None,
                    ip_address=self._client_ip(),
                    details=f"Validation failed on {exc.field}: {exc.message}",
                    severity="info",
                )
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": exc.message,
                    "field": exc.field,
                    "sqli_blocked": bool(sqli_hits),
                },
            )
            return

        if self.db.get_user_by_username(username) is not None:
            self._send_json(
                HTTPStatus.CONFLICT,
                {"error": "Username is already registered.", "field": "username"},
            )
            return
        if self.db.get_user_by_email(email) is not None:
            self._send_json(
                HTTPStatus.CONFLICT,
                {"error": "Email address is already registered.", "field": "email"},
            )
            return

        password_hash, normalized_algo = hash_password(password, algo=hash_algo)
        user = self.db.create_user(
            username=username,
            email=email,
            password_hash=password_hash,
            hash_algo=normalized_algo,
        )
        self.db.log_event(
            "register_success",
            username=user.username,
            ip_address=self._client_ip(),
            details=f"User registered with {normalized_algo} password hash.",
            severity="info",
        )
        self._send_json(
            HTTPStatus.CREATED,
            {
                "status": "registered",
                "user": _public_user_dict(user),
            },
        )

    def _handle_login(self, payload: dict[str, object]) -> None:
        raw_username = payload.get("username")
        raw_password = payload.get("password")
        sqli_hits = detect_sqli_patterns(raw_username)

        try:
            username = validate_username(raw_username)
        except ValidationError as exc:
            if sqli_hits:
                self.db.log_event(
                    "sqli_attempt_blocked",
                    username=str(raw_username)[:64] if raw_username else None,
                    ip_address=self._client_ip(),
                    details=f"Allowlist + parameterized SQL blocked SQLi payload ({', '.join(sqli_hits[:3])}).",
                    severity="warning",
                )
            else:
                self.db.log_event(
                    "login_rejected",
                    username=str(raw_username)[:64] if raw_username else None,
                    ip_address=self._client_ip(),
                    details=f"Invalid username format: {exc.message}",
                    severity="info",
                )
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": exc.message,
                    "field": "username",
                    "sqli_blocked": bool(sqli_hits),
                },
            )
            return

        if not isinstance(raw_password, str) or not raw_password:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Password is required.", "field": "password"},
            )
            return

        user = self.db.get_user_by_username(username)
        if user is None:
            # Perform dummy check timing symmetry without leaking user existence
            verify_password(raw_password, "$2b$12$C6UzMDM.H6dfI/f/IKxGhu6y6v9r7bG2W3wQxN0YQp6W5K8U0qY6u", "bcrypt")
            self.db.log_event(
                "login_failed",
                username=username,
                ip_address=self._client_ip(),
                details="Failed login for unknown username.",
                severity="warning",
            )
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Invalid username or password."},
            )
            return

        locked, locked_until = self.db.is_user_locked(user)
        if locked:
            self.db.log_event(
                "account_locked_reject",
                username=user.username,
                ip_address=self._client_ip(),
                details=f"Blocked login attempt while account locked until {locked_until}.",
                severity="warning",
            )
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": "Account is temporarily locked due to repeated failed login attempts.",
                    "locked_until": locked_until,
                },
            )
            return

        if not verify_password(raw_password, user.password_hash, user.hash_algo):
            attempts, now_locked, new_locked_until = self.db.record_failed_attempt(user.id)
            if now_locked:
                self.db.log_event(
                    "account_locked",
                    username=user.username,
                    ip_address=self._client_ip(),
                    details=f"Account locked after {attempts} failed login attempts until {new_locked_until}.",
                    severity="warning",
                )
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "error": f"Account locked after {attempts} failed attempts.",
                        "locked_until": new_locked_until,
                        "failed_attempts": attempts,
                    },
                )
                return

            remaining = max(0, self.db.max_failed_attempts - attempts)
            self.db.log_event(
                "login_failed",
                username=user.username,
                ip_address=self._client_ip(),
                details=f"Invalid password (attempt {attempts}/{self.db.max_failed_attempts}).",
                severity="warning",
            )
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {
                    "error": "Invalid username or password.",
                    "failed_attempts": attempts,
                    "attempts_remaining": remaining,
                },
            )
            return

        if user.totp_enabled and user.totp_secret:
            pending_token = self.db.create_pending_2fa(user.id)
            self.db.log_event(
                "login_2fa_challenge",
                username=user.username,
                ip_address=self._client_ip(),
                details="Password verified; issued short-lived pending 2FA challenge.",
                severity="info",
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "2fa_required",
                    "pending_token": pending_token,
                    "username": user.username,
                },
            )
            return

        self.db.reset_failed_attempts(user.id)
        raw_token, session = self.db.create_session(
            user.id,
            user_agent=self.headers.get("User-Agent", ""),
        )
        self.db.log_event(
            "login_success",
            username=user.username,
            ip_address=self._client_ip(),
            details=f"Authenticated via {user.hash_algo}; session digest stored.",
            severity="info",
        )
        self._send_json(
            HTTPStatus.OK,
            {
                "status": "authenticated",
                "user": _public_user_dict(user),
                "session": _public_session_dict(session),
                "csrf_token": session.csrf_token,
            },
            extra_headers=[
                ("Set-Cookie", self._build_session_cookie(raw_token, self.db.session_ttl_seconds))
            ],
        )

    def _handle_login_2fa(self, payload: dict[str, object]) -> None:
        pending_token = payload.get("pending_token")
        raw_code = payload.get("code")
        if not isinstance(pending_token, str) or not pending_token:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Missing pending 2FA token.", "field": "pending_token"},
            )
            return

        try:
            code = validate_totp_code(raw_code)
        except ValidationError as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": exc.message, "field": exc.field},
            )
            return

        user = self.db.get_pending_2fa_user(pending_token)
        if user is None or not user.totp_enabled or not user.totp_secret:
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Pending 2FA challenge is invalid or expired."},
            )
            return

        locked, locked_until = self.db.is_user_locked(user)
        if locked:
            self.db.consume_pending_2fa(pending_token)
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": "Account is temporarily locked.",
                    "locked_until": locked_until,
                },
            )
            return

        if not verify_totp_code(user.totp_secret, code, valid_window=1):
            attempts, now_locked, new_locked_until = self.db.record_failed_attempt(user.id)
            if now_locked:
                self.db.consume_pending_2fa(pending_token)
                self.db.log_event(
                    "account_locked",
                    username=user.username,
                    ip_address=self._client_ip(),
                    details=f"Account locked after repeated invalid 2FA attempts until {new_locked_until}.",
                    severity="warning",
                )
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "error": f"Account locked after {attempts} failed attempts.",
                        "locked_until": new_locked_until,
                    },
                )
                return
            self.db.log_event(
                "2fa_failed",
                username=user.username,
                ip_address=self._client_ip(),
                details="Invalid 6-digit TOTP code during login challenge.",
                severity="warning",
            )
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid 2FA verification code."})
            return

        self.db.consume_pending_2fa(pending_token)
        self.db.reset_failed_attempts(user.id)
        raw_token, session = self.db.create_session(
            user.id,
            user_agent=self.headers.get("User-Agent", ""),
        )
        self.db.log_event(
            "login_2fa_success",
            username=user.username,
            ip_address=self._client_ip(),
            details="TOTP 2FA verified; session created and pending token consumed.",
            severity="info",
        )
        self._send_json(
            HTTPStatus.OK,
            {
                "status": "authenticated",
                "user": _public_user_dict(user),
                "session": _public_session_dict(session),
                "csrf_token": session.csrf_token,
            },
            extra_headers=[
                ("Set-Cookie", self._build_session_cookie(raw_token, self.db.session_ttl_seconds))
            ],
        )

    def _handle_logout(self, payload: dict[str, object]) -> None:
        ctx = self._require_session()
        if ctx is None:
            return
        raw_token, session, user = ctx
        if not self._require_csrf(session, user, payload):
            return

        self.db.revoke_session(raw_token)
        self.db.log_event(
            "logout",
            username=user.username,
            ip_address=self._client_ip(),
            details="Session revoked in database and cookie cleared.",
            severity="info",
        )
        self._send_json(
            HTTPStatus.OK,
            {"status": "logged_out"},
            extra_headers=[("Set-Cookie", self._build_session_cookie("", 0))],
        )

    def _handle_2fa_setup(self, payload: dict[str, object]) -> None:
        ctx = self._require_session()
        if ctx is None:
            return
        _, session, user = ctx
        if not self._require_csrf(session, user, payload):
            return

        secret = generate_totp_secret()
        self.db.set_totp_secret(user.id, secret)
        uri = get_totp_uri(secret, user.username)
        qr_svg = generate_qr_svg(uri)
        self.db.log_event(
            "2fa_setup_initiated",
            username=user.username,
            ip_address=self._client_ip(),
            details="Generated new TOTP secret and inline SVG QR code.",
            severity="info",
        )
        self._send_json(
            HTTPStatus.OK,
            {
                "secret": secret,
                "otpauth_uri": uri,
                "qr_svg": qr_svg,
                "totp_enabled": False,
            },
        )

    def _handle_2fa_enable(self, payload: dict[str, object]) -> None:
        ctx = self._require_session()
        if ctx is None:
            return
        _, session, user = ctx
        if not self._require_csrf(session, user, payload):
            return

        try:
            code = validate_totp_code(payload.get("code"))
        except ValidationError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": exc.message, "field": exc.field})
            return

        if not user.totp_secret:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Run 2FA setup first before enabling."},
            )
            return

        if not verify_totp_code(user.totp_secret, code, valid_window=1):
            self.db.log_event(
                "2fa_enable_failed",
                username=user.username,
                ip_address=self._client_ip(),
                details="Invalid TOTP verification code during enrollment.",
                severity="warning",
            )
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid 6-digit TOTP code."})
            return

        self.db.enable_totp(user.id)
        self.db.log_event(
            "2fa_enabled",
            username=user.username,
            ip_address=self._client_ip(),
            details="RFC 6238 TOTP 2FA enabled on account.",
            severity="info",
        )
        self._send_json(HTTPStatus.OK, {"status": "2fa_enabled", "totp_enabled": True})

    def _handle_2fa_disable(self, payload: dict[str, object]) -> None:
        ctx = self._require_session()
        if ctx is None:
            return
        _, session, user = ctx
        if not self._require_csrf(session, user, payload):
            return

        raw_code = payload.get("code")
        raw_password = payload.get("password")

        if user.totp_enabled:
            verified = False
            if isinstance(raw_code, str) and raw_code.strip():
                try:
                    code = validate_totp_code(raw_code)
                except ValidationError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": exc.message, "field": exc.field})
                    return
                verified = bool(user.totp_secret and verify_totp_code(user.totp_secret, code, valid_window=1))
            elif isinstance(raw_password, str) and raw_password:
                verified = verify_password(raw_password, user.password_hash, user.hash_algo)
            else:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Provide current 6-digit TOTP code or account password to disable 2FA."},
                )
                return

            if not verified:
                self.db.log_event(
                    "2fa_disable_failed",
                    username=user.username,
                    ip_address=self._client_ip(),
                    details="Verification failed when attempting to disable 2FA.",
                    severity="warning",
                )
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Verification failed."})
                return

        self.db.disable_totp(user.id)
        self.db.log_event(
            "2fa_disabled",
            username=user.username,
            ip_address=self._client_ip(),
            details="TOTP 2FA disabled on account.",
            severity="info",
        )
        self._send_json(HTTPStatus.OK, {"status": "2fa_disabled", "totp_enabled": False})


def create_server(
    host: str = "127.0.0.1",
    port: int = 8004,
    db_path: str | Path = DEFAULT_DB_PATH,
    db: AuthDatabase | None = None,
) -> ThreadingHTTPServer:
    """Instantiate a configured ThreadingHTTPServer bound to a dedicated AuthDatabase."""
    database = db if db is not None else AuthDatabase(db_path=db_path)

    class ConfiguredHandler(SecureAuthHandler):
        pass

    ConfiguredHandler.db = database
    return ThreadingHTTPServer((host, port), ConfiguredHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the Secure Login & 2FA Web Application")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8004, help="Bind port (default: 8004)")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite database path")
    args = parser.parse_args()

    server = create_server(host=args.host, port=args.port, db_path=args.db)
    actual_port = server.server_address[1]
    print(f"Secure Login & 2FA Server running at http://{args.host}:{actual_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
