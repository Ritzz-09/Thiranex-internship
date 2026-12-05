"""Parameterized SQLite persistence layer for users, sessions, pending 2FA, and audit logs."""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from security import (
    generate_csrf_token,
    generate_session_token,
    hash_token,
    mask_password_hash,
)

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "auth.db"
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
SESSION_TTL_SECONDS = 3600
PENDING_2FA_TTL_SECONDS = 300


def utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc)


def to_iso(dt: datetime) -> str:
    """Serialize a timezone-aware UTC datetime as ISO-8601."""
    return dt.astimezone(timezone.utc).isoformat()


def from_iso(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a UTC datetime."""
    if not value:
        return None
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class UserRecord:
    id: int
    username: str
    email: str
    password_hash: str
    hash_algo: str
    totp_secret: str | None
    totp_enabled: bool
    failed_attempts: int
    locked_until: str | None
    created_at: str


@dataclass(frozen=True)
class SessionRecord:
    token_hash: str
    user_id: int
    csrf_token: str
    expires_at: str
    created_at: str
    user_agent: str


class AuthDatabase:
    """Thread-safe SQLite repository using strictly parameterized queries."""

    def __init__(
        self,
        db_path: str | Path = DEFAULT_DB_PATH,
        max_failed_attempts: int = MAX_FAILED_ATTEMPTS,
        lockout_seconds: int = LOCKOUT_SECONDS,
        session_ttl_seconds: int = SESSION_TTL_SECONDS,
        pending_2fa_ttl_seconds: int = PENDING_2FA_TTL_SECONDS,
    ) -> None:
        self.db_path = str(db_path)
        self.max_failed_attempts = max_failed_attempts
        self.lockout_seconds = lockout_seconds
        self.session_ttl_seconds = session_ttl_seconds
        self.pending_2fa_ttl_seconds = pending_2fa_ttl_seconds
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA foreign_keys = ON;")
            cur.execute("PRAGMA journal_mode = WAL;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    hash_algo TEXT NOT NULL,
                    totp_secret TEXT,
                    totp_enabled INTEGER NOT NULL DEFAULT 0,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    csrf_token TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    user_agent TEXT NOT NULL DEFAULT ''
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_2fa (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    username TEXT,
                    ip_address TEXT,
                    details TEXT,
                    severity TEXT NOT NULL DEFAULT 'info',
                    created_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    @staticmethod
    def _row_to_user(row: sqlite3.Row | None) -> UserRecord | None:
        if row is None:
            return None
        return UserRecord(
            id=int(row["id"]),
            username=str(row["username"]),
            email=str(row["email"]),
            password_hash=str(row["password_hash"]),
            hash_algo=str(row["hash_algo"]),
            totp_secret=row["totp_secret"],
            totp_enabled=bool(row["totp_enabled"]),
            failed_attempts=int(row["failed_attempts"]),
            locked_until=row["locked_until"],
            created_at=str(row["created_at"]),
        )

    def create_user(
        self,
        username: str,
        email: str,
        password_hash: str,
        hash_algo: str,
    ) -> UserRecord:
        """Insert a new user record using parameterized SQL."""
        now_iso = to_iso(utc_now())
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO users (
                    username, email, password_hash, hash_algo,
                    totp_secret, totp_enabled, failed_attempts, locked_until, created_at
                )
                VALUES (?, ?, ?, ?, NULL, 0, 0, NULL, ?);
                """,
                (username, email, password_hash, hash_algo, now_iso),
            )
            self._conn.commit()
            user_id = cur.lastrowid
            row = self._conn.execute(
                "SELECT * FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
            user = self._row_to_user(row)
            assert user is not None
            return user

    def get_user_by_username(self, username: str) -> UserRecord | None:
        """Fetch a user by exact username using parameterized SQL."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?;",
                (username,),
            ).fetchone()
            return self._row_to_user(row)

    def get_user_by_id(self, user_id: int) -> UserRecord | None:
        """Fetch a user by primary key."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
            return self._row_to_user(row)

    def get_user_by_email(self, email: str) -> UserRecord | None:
        """Fetch a user by email address."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE email = ?;",
                (email,),
            ).fetchone()
            return self._row_to_user(row)

    def is_user_locked(self, user: UserRecord, now: datetime | None = None) -> tuple[bool, str | None]:
        """Check whether the account is currently locked; clears expired lockouts."""
        current = now or utc_now()
        locked_dt = from_iso(user.locked_until)
        if locked_dt is None:
            return False, None
        if locked_dt > current:
            return True, user.locked_until
        # Lockout expired: reset counters cleanly
        self.reset_failed_attempts(user.id)
        return False, None

    def record_failed_attempt(
        self,
        user_id: int,
        now: datetime | None = None,
    ) -> tuple[int, bool, str | None]:
        """Increment failed_attempts and apply lockout if threshold is reached."""
        current = now or utc_now()
        with self._lock:
            row = self._conn.execute(
                "SELECT failed_attempts, locked_until FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
            if row is None:
                return 0, False, None

            existing_lock = from_iso(row["locked_until"])
            if existing_lock is not None and existing_lock <= current:
                attempts = 1
            else:
                attempts = int(row["failed_attempts"]) + 1

            locked_until_iso: str | None = None
            is_locked = False
            if attempts >= self.max_failed_attempts:
                is_locked = True
                locked_until_iso = to_iso(current + timedelta(seconds=self.lockout_seconds))

            self._conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?;",
                (attempts, locked_until_iso, user_id),
            )
            self._conn.commit()
            return attempts, is_locked, locked_until_iso

    def reset_failed_attempts(self, user_id: int) -> None:
        """Clear failed login counter and lockout timestamp."""
        with self._lock:
            self._conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?;",
                (user_id,),
            )
            self._conn.commit()

    def set_totp_secret(self, user_id: int, secret: str) -> None:
        """Store a newly provisioned TOTP secret (remains disabled until verified)."""
        with self._lock:
            self._conn.execute(
                "UPDATE users SET totp_secret = ?, totp_enabled = 0 WHERE id = ?;",
                (secret, user_id),
            )
            self._conn.commit()

    def enable_totp(self, user_id: int) -> None:
        """Activate 2FA for a user whose TOTP secret was verified."""
        with self._lock:
            self._conn.execute(
                "UPDATE users SET totp_enabled = 1 WHERE id = ?;",
                (user_id,),
            )
            self._conn.commit()

    def disable_totp(self, user_id: int) -> None:
        """Disable 2FA and remove the TOTP secret."""
        with self._lock:
            self._conn.execute(
                "UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE id = ?;",
                (user_id,),
            )
            self._conn.commit()

    def create_session(
        self,
        user_id: int,
        user_agent: str = "",
        now: datetime | None = None,
    ) -> tuple[str, SessionRecord]:
        """Create a session, storing only SHA-256(token) in SQLite.

        Returns ``(raw_session_token, SessionRecord)``.
        """
        current = now or utc_now()
        raw_token = generate_session_token()
        token_digest = hash_token(raw_token)
        csrf_token = generate_csrf_token()
        created_iso = to_iso(current)
        expires_iso = to_iso(current + timedelta(seconds=self.session_ttl_seconds))
        safe_ua = (user_agent or "")[:256]

        with self._lock:
            self._conn.execute(
                "DELETE FROM sessions WHERE expires_at <= ?;",
                (created_iso,),
            )
            self._conn.execute(
                """
                INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, created_at, user_agent)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (token_digest, user_id, csrf_token, expires_iso, created_iso, safe_ua),
            )
            self._conn.commit()

        record = SessionRecord(
            token_hash=token_digest,
            user_id=user_id,
            csrf_token=csrf_token,
            expires_at=expires_iso,
            created_at=created_iso,
            user_agent=safe_ua,
        )
        return raw_token, record

    def get_session_with_user(
        self,
        raw_token: str,
        now: datetime | None = None,
    ) -> tuple[SessionRecord, UserRecord] | None:
        """Look up a non-expired session by SHA-256(raw_token) and return (session, user)."""
        if not raw_token:
            return None
        current = now or utc_now()
        token_digest = hash_token(raw_token)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    s.token_hash, s.user_id, s.csrf_token, s.expires_at,
                    s.created_at AS session_created_at, s.user_agent,
                    u.id, u.username, u.email, u.password_hash, u.hash_algo,
                    u.totp_secret, u.totp_enabled, u.failed_attempts, u.locked_until,
                    u.created_at AS user_created_at
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?;
                """,
                (token_digest,),
            ).fetchone()
            if row is None:
                return None

            expires_dt = from_iso(row["expires_at"])
            if expires_dt is None or expires_dt <= current:
                self._conn.execute(
                    "DELETE FROM sessions WHERE token_hash = ?;",
                    (token_digest,),
                )
                self._conn.commit()
                return None

            session = SessionRecord(
                token_hash=str(row["token_hash"]),
                user_id=int(row["user_id"]),
                csrf_token=str(row["csrf_token"]),
                expires_at=str(row["expires_at"]),
                created_at=str(row["session_created_at"]),
                user_agent=str(row["user_agent"] or ""),
            )
            user = UserRecord(
                id=int(row["id"]),
                username=str(row["username"]),
                email=str(row["email"]),
                password_hash=str(row["password_hash"]),
                hash_algo=str(row["hash_algo"]),
                totp_secret=row["totp_secret"],
                totp_enabled=bool(row["totp_enabled"]),
                failed_attempts=int(row["failed_attempts"]),
                locked_until=row["locked_until"],
                created_at=str(row["user_created_at"]),
            )
            return session, user

    def revoke_session(self, raw_token: str) -> bool:
        """Delete a session from SQLite by its SHA-256 token digest."""
        if not raw_token:
            return False
        token_digest = hash_token(raw_token)
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?;",
                (token_digest,),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def create_pending_2fa(self, user_id: int, now: datetime | None = None) -> str:
        """Create a short-lived pending 2FA challenge token (only SHA-256 stored)."""
        current = now or utc_now()
        raw_token = generate_session_token()
        token_digest = hash_token(raw_token)
        created_iso = to_iso(current)
        expires_iso = to_iso(current + timedelta(seconds=self.pending_2fa_ttl_seconds))
        with self._lock:
            self._conn.execute(
                "DELETE FROM pending_2fa WHERE expires_at <= ?;",
                (created_iso,),
            )
            self._conn.execute(
                """
                INSERT INTO pending_2fa (token_hash, user_id, expires_at, created_at)
                VALUES (?, ?, ?, ?);
                """,
                (token_digest, user_id, expires_iso, created_iso),
            )
            self._conn.commit()
        return raw_token

    def get_pending_2fa_user(
        self,
        raw_token: str,
        now: datetime | None = None,
    ) -> UserRecord | None:
        """Validate a pending 2FA token and return its user if unexpired."""
        if not raw_token:
            return None
        current = now or utc_now()
        token_digest = hash_token(raw_token)
        with self._lock:
            row = self._conn.execute(
                "SELECT user_id, expires_at FROM pending_2fa WHERE token_hash = ?;",
                (token_digest,),
            ).fetchone()
            if row is None:
                return None
            expires_dt = from_iso(row["expires_at"])
            if expires_dt is None or expires_dt <= current:
                self._conn.execute(
                    "DELETE FROM pending_2fa WHERE token_hash = ?;",
                    (token_digest,),
                )
                self._conn.commit()
                return None
            return self.get_user_by_id(int(row["user_id"]))

    def consume_pending_2fa(self, raw_token: str) -> None:
        """Delete a pending 2FA token after successful verification."""
        if not raw_token:
            return
        token_digest = hash_token(raw_token)
        with self._lock:
            self._conn.execute(
                "DELETE FROM pending_2fa WHERE token_hash = ?;",
                (token_digest,),
            )
            self._conn.commit()

    def log_event(
        self,
        event_type: str,
        username: str | None = None,
        ip_address: str | None = None,
        details: str | None = None,
        severity: str = "info",
    ) -> None:
        """Append a security audit log entry to auth_events."""
        now_iso = to_iso(utc_now())
        safe_username = (username or "")[:64] if username is not None else None
        safe_details = (details or "")[:300] if details is not None else None
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO auth_events (event_type, username, ip_address, details, severity, created_at)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (event_type, safe_username, ip_address, safe_details, severity, now_iso),
            )
            self._conn.commit()

    def list_recent_events(self, limit: int = 30) -> list[dict[str, object]]:
        """Return recent security audit events in reverse chronological order."""
        clamped = max(1, min(limit, 100))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, event_type, username, ip_address, details, severity, created_at
                FROM auth_events
                ORDER BY id DESC
                LIMIT ?;
                """,
                (clamped,),
            ).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "event_type": r["event_type"],
                    "username": r["username"],
                    "ip_address": r["ip_address"],
                    "details": r["details"],
                    "severity": r["severity"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def inspect_security_state(
        self,
        current_session: SessionRecord | None = None,
        current_user: UserRecord | None = None,
        event_limit: int = 25,
    ) -> dict[str, object]:
        """Return sanitized storage telemetry proving no plaintext secrets are persisted."""
        now_iso = to_iso(utc_now())
        with self._lock:
            user_rows = self._conn.execute(
                """
                SELECT username, hash_algo, password_hash, totp_enabled, failed_attempts, locked_until, created_at
                FROM users
                ORDER BY id DESC
                LIMIT 20;
                """
            ).fetchall()
            active_sessions_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM sessions WHERE expires_at > ?;",
                (now_iso,),
            ).fetchone()
            total_users_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM users;"
            ).fetchone()

        masked_users = [
            {
                "username": str(r["username"]),
                "hash_algo": str(r["hash_algo"]),
                "hash_prefix": mask_password_hash(str(r["password_hash"])),
                "totp_enabled": bool(r["totp_enabled"]),
                "failed_attempts": int(r["failed_attempts"]),
                "locked_until": r["locked_until"],
                "created_at": str(r["created_at"]),
            }
            for r in user_rows
        ]

        session_info = None
        if current_session is not None and current_user is not None:
            session_info = {
                "username": current_user.username,
                "token_hash_prefix": current_session.token_hash[:16] + "...",
                "token_storage": "sha256(raw_cookie_token)",
                "expires_at": current_session.expires_at,
                "created_at": current_session.created_at,
                "user_agent": current_session.user_agent,
                "hash_algo": current_user.hash_algo,
                "hash_prefix": mask_password_hash(current_user.password_hash),
            }

        return {
            "total_users": int(total_users_row["cnt"]) if total_users_row else 0,
            "active_sessions": int(active_sessions_row["cnt"]) if active_sessions_row else 0,
            "current_session": session_info,
            "stored_users": masked_users,
            "recent_events": self.list_recent_events(limit=event_limit),
        }
