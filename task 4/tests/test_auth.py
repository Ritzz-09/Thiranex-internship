"""Comprehensive unit and security tests for Task 4 (Secure Login & 2FA System)."""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import unittest
from datetime import timedelta
from http.cookies import SimpleCookie
from pathlib import Path

import pyotp

TASK4_DIR = Path(__file__).resolve().parents[1]
if str(TASK4_DIR) not in sys.path:
    sys.path.insert(0, str(TASK4_DIR))

from db import AuthDatabase, to_iso, utc_now  # noqa: E402
from qr_svg import generate_qr_svg  # noqa: E402
from security import (  # noqa: E402
    generate_session_token,
    hash_password,
    hash_token,
    mask_password_hash,
    verify_password,
    verify_totp_code,
)
from validation import (  # noqa: E402
    ValidationError,
    validate_email,
    validate_hash_algo,
    validate_password,
    validate_totp_code,
    validate_username,
)
from web_app import SESSION_COOKIE_NAME, create_server  # noqa: E402


class TestSecurityPrimitives(unittest.TestCase):
    def test_argon2id_and_bcrypt_hash_and_verify(self) -> None:
        pw = "S3cure!Pass#2026"
        a_hash, a_algo = hash_password(pw, "argon2id")
        self.assertEqual(a_algo, "argon2id")
        self.assertTrue(a_hash.startswith("$argon2id$"))
        self.assertTrue(verify_password(pw, a_hash, a_algo))
        self.assertFalse(verify_password("Wrong!Pass#2026", a_hash, a_algo))
        self.assertNotIn(pw, a_hash)

        b_hash, b_algo = hash_password(pw, "bcrypt")
        self.assertEqual(b_algo, "bcrypt")
        self.assertTrue(b_hash.startswith("$2b$12$"))
        self.assertTrue(verify_password(pw, b_hash, b_algo))
        self.assertFalse(verify_password("Wrong!Pass#2026", b_hash, b_algo))
        self.assertNotIn(pw, b_hash)

        self.assertTrue(mask_password_hash(a_hash).startswith("$argon2id$"))
        self.assertIn("<redacted>", mask_password_hash(a_hash))
        self.assertTrue(mask_password_hash(b_hash).startswith("$2b$12$"))
        self.assertIn("<redacted>", mask_password_hash(b_hash))

    def test_token_and_qr_svg_generation(self) -> None:
        raw = generate_session_token()
        digest = hash_token(raw)
        self.assertGreaterEqual(len(raw), 32)
        self.assertEqual(len(digest), 64)
        self.assertNotEqual(raw, digest)

        svg = generate_qr_svg("otpauth://totp/ThiranexSecureAuth:alice?secret=JBSWY3DPEHPK3PXP&issuer=ThiranexSecureAuth")
        self.assertTrue(svg.startswith("<svg "))
        self.assertIn("</svg>", svg)
        self.assertNotIn("https://", svg)
        self.assertNotIn("<script", svg.lower())
        self.assertNotIn("JBSWY3DPEHPK3PXP", svg)


class TestValidation(unittest.TestCase):
    def test_valid_inputs(self) -> None:
        self.assertEqual(validate_username("alice_01.sec-dev"), "alice_01.sec-dev")
        self.assertEqual(validate_email("Alice@Example.COM"), "Alice@example.com")
        self.assertEqual(validate_password("Str0ng!Pass1"), "Str0ng!Pass1")
        self.assertEqual(validate_totp_code("042819"), "042819")
        self.assertEqual(validate_hash_algo("BCRYPT"), "bcrypt")

    def test_rejects_malformed_and_sqli_inputs(self) -> None:
        bad_usernames = [
            "ab",
            "a" * 33,
            "alice bob",
            "admin'--",
            "' OR '1'='1",
            "admin'; DROP TABLE users;--",
            "../root",
        ]
        for u in bad_usernames:
            with self.subTest(username=u):
                with self.assertRaises(ValidationError):
                    validate_username(u)

        for email in ("not-an-email", "a'b@example.com", "user@localhost", "a b@example.com"):
            with self.subTest(email=email):
                with self.assertRaises(ValidationError):
                    validate_email(email)

        for pw in ("Ab1!xyz", "alllower1!", "ALLUPPER1!", "NoDigits!Aa", "NoSymbols123Aa"):
            with self.subTest(password=pw):
                with self.assertRaises(ValidationError):
                    validate_password(pw)

        for code in ("12345", "1234567", "12ab56", ""):
            with self.subTest(code=code):
                with self.assertRaises(ValidationError):
                    validate_totp_code(code)

        with self.assertRaises(ValidationError):
            validate_hash_algo("md5")


class TestDatabaseAndLockout(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test_auth.db"
        self.db = AuthDatabase(db_path=self.db_path, max_failed_attempts=5, lockout_seconds=60)

    def tearDown(self) -> None:
        self.db.close()
        self.tmpdir.cleanup()

    def test_no_plaintext_password_or_raw_token_in_sqlite_file(self) -> None:
        secret_pw = "UniqueSecret#Pw99!"
        pw_hash, algo = hash_password(secret_pw, "argon2id")
        user = self.db.create_user("alice_db", "alice@example.com", pw_hash, algo)
        raw_token, session = self.db.create_session(user.id, user_agent="TestAgent/1.0")
        self.db.close()

        raw_db_bytes = self.db_path.read_bytes()
        self.assertNotIn(secret_pw.encode("utf-8"), raw_db_bytes)
        self.assertNotIn(raw_token.encode("utf-8"), raw_db_bytes)
        self.assertIn(session.token_hash.encode("utf-8"), raw_db_bytes)

        # Re-open for tearDown safety
        self.db = AuthDatabase(db_path=self.db_path)

    def test_parameterized_queries_neutralize_sqli(self) -> None:
        pw_hash, algo = hash_password("Strong#Pass1", "bcrypt")
        self.db.create_user("real_user", "real@example.com", pw_hash, algo)

        self.assertIsNone(self.db.get_user_by_username("' OR '1'='1"))
        self.assertIsNone(self.db.get_user_by_username("real_user'; DROP TABLE users;--"))
        # Confirm users table still exists and holds real_user
        self.assertIsNotNone(self.db.get_user_by_username("real_user"))


class TestWebAuthEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "web_auth.db"
        self.db = AuthDatabase(db_path=self.db_path, max_failed_attempts=5, lockout_seconds=120)
        self.server = create_server(host="127.0.0.1", port=0, db=self.db)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.db.close()
        self.tmpdir.cleanup()

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, object] | None = None,
        cookie: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, object], str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        req_headers = dict(headers or {})
        if cookie:
            req_headers["Cookie"] = f"{SESSION_COOKIE_NAME}={cookie}"
        raw_body = None
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw_body, headers=req_headers)
        resp = conn.getresponse()
        raw_resp = resp.read().decode("utf-8")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(raw_resp) if raw_resp else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw_resp}
        return resp.status, resp_headers, parsed, raw_resp

    @staticmethod
    def _extract_cookie(headers: dict[str, str]) -> tuple[str | None, str]:
        set_cookie = headers.get("set-cookie", "")
        if not set_cookie:
            return None, ""
        c = SimpleCookie()
        c.load(set_cookie)
        morsel = c.get(SESSION_COOKIE_NAME)
        return (morsel.value if morsel else None), set_cookie

    def test_security_headers_present(self) -> None:
        status, headers, _, raw = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Secure Login", raw)
        self.assertIn("default-src 'self'", headers.get("content-security-policy", ""))
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(headers.get("cache-control"), "no-store")

    def test_register_and_login_argon2id_and_bcrypt_and_logout_csrf(self) -> None:
        # Register Argon2id user
        pw_a = "Argon2id!Strong9"
        st, _, data, _ = self._request(
            "POST",
            "/api/register",
            {
                "username": "alice.argon",
                "email": "alice@example.com",
                "password": pw_a,
                "hash_algo": "argon2id",
            },
        )
        self.assertEqual(st, 201)
        self.assertEqual(data["user"]["hash_algo"], "argon2id")
        self.assertTrue(str(data["user"]["hash_prefix"]).startswith("$argon2id$"))

        # Register bcrypt user
        pw_b = "Bcrypt!Strong99"
        st, _, data_b, _ = self._request(
            "POST",
            "/api/register",
            {
                "username": "bob_bcrypt",
                "email": "bob@example.com",
                "password": pw_b,
                "hash_algo": "bcrypt",
            },
        )
        self.assertEqual(st, 201)
        self.assertEqual(data_b["user"]["hash_algo"], "bcrypt")
        self.assertTrue(str(data_b["user"]["hash_prefix"]).startswith("$2b$12$"))

        # Login with bcrypt user
        st, hdrs, login_data, _ = self._request(
            "POST",
            "/api/login",
            {"username": "bob_bcrypt", "password": pw_b},
        )
        self.assertEqual(st, 200)
        self.assertEqual(login_data["status"], "authenticated")
        cookie_val, set_cookie_raw = self._extract_cookie(hdrs)
        self.assertIsNotNone(cookie_val)
        self.assertIn("HttpOnly", set_cookie_raw)
        self.assertIn("SameSite=Lax", set_cookie_raw)
        self.assertIn("Path=/", set_cookie_raw)
        csrf_token = str(login_data["csrf_token"])

        # /api/me works with cookie
        st, _, me_data, _ = self._request("GET", "/api/me", cookie=cookie_val)
        self.assertEqual(st, 200)
        self.assertEqual(me_data["user"]["username"], "bob_bcrypt")

        # /api/security-inspect masks hashes and session token
        st, _, inspect_data, _ = self._request("GET", "/api/security-inspect", cookie=cookie_val)
        self.assertEqual(st, 200)
        self.assertEqual(inspect_data["current_session"]["token_storage"], "sha256(raw_cookie_token)")
        self.assertNotIn(cookie_val, json.dumps(inspect_data))
        self.assertNotIn(pw_b, json.dumps(inspect_data))

        # Logout without CSRF fails with 403
        st, _, _, _ = self._request("POST", "/api/logout", {}, cookie=cookie_val)
        self.assertEqual(st, 403)

        # Logout with wrong CSRF fails with 403
        st, _, _, _ = self._request(
            "POST",
            "/api/logout",
            {},
            cookie=cookie_val,
            headers={"X-CSRF-Token": "wrong-token"},
        )
        self.assertEqual(st, 403)

        # Logout with valid CSRF succeeds and revokes session
        st, hdrs, _, _ = self._request(
            "POST",
            "/api/logout",
            {},
            cookie=cookie_val,
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        self.assertIn("Max-Age=0", hdrs.get("set-cookie", ""))

        # Reusing revoked cookie returns 401
        st, _, _, _ = self._request("GET", "/api/me", cookie=cookie_val)
        self.assertEqual(st, 401)

    def test_sqli_payloads_blocked_and_logged(self) -> None:
        self._request(
            "POST",
            "/api/register",
            {
                "username": "legit_user",
                "email": "legit@example.com",
                "password": "Valid!Password1",
                "hash_algo": "argon2id",
            },
        )
        for payload in ("' OR '1'='1", "admin'; DROP TABLE users;--", "1' UNION SELECT * FROM users--"):
            st, hdrs, data, _ = self._request(
                "POST",
                "/api/login",
                {"username": payload, "password": "anything"},
            )
            self.assertEqual(st, 400)
            self.assertTrue(data.get("sqli_blocked"))
            self.assertNotIn("set-cookie", hdrs)

        events = self.db.list_recent_events(limit=10)
        sqli_events = [e for e in events if e["event_type"] == "sqli_attempt_blocked"]
        self.assertGreaterEqual(len(sqli_events), 3)
        self.assertIsNotNone(self.db.get_user_by_username("legit_user"))

    def test_brute_force_lockout_and_expiry(self) -> None:
        pw = "Lockout!Test123"
        self._request(
            "POST",
            "/api/register",
            {
                "username": "lock_target",
                "email": "lock@example.com",
                "password": pw,
                "hash_algo": "argon2id",
            },
        )
        for i in range(4):
            st, _, _, _ = self._request(
                "POST",
                "/api/login",
                {"username": "lock_target", "password": "Wrong!Password9"},
            )
            self.assertEqual(st, 401, msg=f"Attempt {i + 1} should return 401")

        # 5th failed attempt triggers lockout (429)
        st, _, data, _ = self._request(
            "POST",
            "/api/login",
            {"username": "lock_target", "password": "Wrong!Password9"},
        )
        self.assertEqual(st, 429)
        self.assertIn("locked_until", data)

        # Even valid password is rejected while locked
        st, _, _, _ = self._request(
            "POST",
            "/api/login",
            {"username": "lock_target", "password": pw},
        )
        self.assertEqual(st, 429)

        # Simulate expired lockout timestamp in DB -> login succeeds
        user = self.db.get_user_by_username("lock_target")
        assert user is not None
        past_iso = to_iso(utc_now() - timedelta(seconds=5))
        with self.db._lock:
            self.db._conn.execute(
                "UPDATE users SET locked_until = ? WHERE id = ?;",
                (past_iso, user.id),
            )
            self.db._conn.commit()

        st, _, data, _ = self._request(
            "POST",
            "/api/login",
            {"username": "lock_target", "password": pw},
        )
        self.assertEqual(st, 200)
        self.assertEqual(data["status"], "authenticated")

    def test_totp_2fa_full_enrollment_login_and_disable(self) -> None:
        pw = "Totp!User2026"
        self._request(
            "POST",
            "/api/register",
            {
                "username": "totp_user",
                "email": "totp@example.com",
                "password": pw,
                "hash_algo": "argon2id",
            },
        )
        st, hdrs, login_data, _ = self._request(
            "POST",
            "/api/login",
            {"username": "totp_user", "password": pw},
        )
        self.assertEqual(st, 200)
        cookie_val, _ = self._extract_cookie(hdrs)
        csrf_token = str(login_data["csrf_token"])

        # Setup 2FA (CSRF required)
        st, _, _, _ = self._request("POST", "/api/2fa/setup", {}, cookie=cookie_val)
        self.assertEqual(st, 403)

        st, _, setup_data, _ = self._request(
            "POST",
            "/api/2fa/setup",
            {},
            cookie=cookie_val,
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        secret = str(setup_data["secret"])
        self.assertTrue(str(setup_data["otpauth_uri"]).startswith("otpauth://totp/"))
        self.assertIn("<svg ", str(setup_data["qr_svg"]))

        # Enable 2FA: wrong code fails, valid TOTP succeeds
        st, _, _, _ = self._request(
            "POST",
            "/api/2fa/enable",
            {"code": "000000"},
            cookie=cookie_val,
            headers={"X-CSRF-Token": csrf_token},
        )
        if not verify_totp_code(secret, "000000", valid_window=1):
            self.assertEqual(st, 401)

        valid_code = pyotp.TOTP(secret).now()
        st, _, enable_data, _ = self._request(
            "POST",
            "/api/2fa/enable",
            {"code": valid_code},
            cookie=cookie_val,
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        self.assertTrue(enable_data["totp_enabled"])

        # Logout
        st, _, _, _ = self._request(
            "POST",
            "/api/logout",
            {},
            cookie=cookie_val,
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)

        # Login now requires 2FA step and does NOT issue session cookie yet
        st, hdrs2, challenge_data, _ = self._request(
            "POST",
            "/api/login",
            {"username": "totp_user", "password": pw},
        )
        self.assertEqual(st, 200)
        self.assertEqual(challenge_data["status"], "2fa_required")
        self.assertNotIn("set-cookie", hdrs2)
        pending_token = str(challenge_data["pending_token"])

        # Complete 2FA login
        code_now = pyotp.TOTP(secret).now()
        st, hdrs3, auth_data, _ = self._request(
            "POST",
            "/api/login/2fa",
            {"pending_token": pending_token, "code": code_now},
        )
        self.assertEqual(st, 200)
        self.assertEqual(auth_data["status"], "authenticated")
        new_cookie, _ = self._extract_cookie(hdrs3)
        self.assertIsNotNone(new_cookie)
        new_csrf = str(auth_data["csrf_token"])

        # Pending token cannot be replayed
        st, _, _, _ = self._request(
            "POST",
            "/api/login/2fa",
            {"pending_token": pending_token, "code": code_now},
        )
        self.assertEqual(st, 401)

        # Disable 2FA
        st, _, disable_data, _ = self._request(
            "POST",
            "/api/2fa/disable",
            {"code": pyotp.TOTP(secret).now()},
            cookie=new_cookie,
            headers={"X-CSRF-Token": new_csrf},
        )
        self.assertEqual(st, 200)
        self.assertFalse(disable_data["totp_enabled"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
