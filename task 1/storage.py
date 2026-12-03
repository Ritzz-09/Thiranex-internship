"""SQLite-backed password history store to prevent password reuse.

Demonstrates core cryptographic storage best practices:
- Never stores plaintext passwords.
- Uses a unique random 128-bit salt (`secrets.token_bytes(16)`) per entry.
- Uses memory-hard key derivation (`hashlib.scrypt`, with PBKDF2-HMAC-SHA256 fallback).
- Verifies candidate passwords using constant-time comparison (`hmac.compare_digest`).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "password_history.db"


@dataclass
class HistoryEntry:
    id: int
    username: str
    algorithm: str
    salt_preview: str
    hash_preview: str
    created_at: str


def _derive_hash(password: str, salt: bytes, algorithm: str | None = None) -> tuple[str, bytes]:
    """Derive a salted cryptographic password hash."""
    pwd_bytes = password.encode("utf-8")
    use_scrypt = (algorithm == "scrypt") or (algorithm is None and hasattr(hashlib, "scrypt"))
    if use_scrypt:
        derived = hashlib.scrypt(pwd_bytes, salt=salt, n=2**14, r=8, p=1, dklen=32)
        return "scrypt(N=16384,r=8,p=1)", derived
    derived = hashlib.pbkdf2_hmac("sha256", pwd_bytes, salt, 310_000, dklen=32)
    return "pbkdf2_sha256(iter=310000)", derived


class PasswordHistoryStore:
    """Manages per-user salted password hashes in SQLite."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS password_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    algorithm TEXT NOT NULL,
                    salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_password_history_user
                ON password_history (username)
                """
            )

    def is_reused(self, password: str, username: str = "default") -> tuple[bool, str | None]:
        """Check if `password` matches any stored hash for `username`.

        Returns (True, created_at_iso) if reused, else (False, None).
        """
        if not password:
            return False, None

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT algorithm, salt, password_hash, created_at
                FROM password_history
                WHERE username = ?
                ORDER BY id DESC
                """,
                (username,),
            ).fetchall()

        for row in rows:
            algo_tag = "scrypt" if row["algorithm"].startswith("scrypt") else "pbkdf2"
            _, candidate_hash = _derive_hash(password, bytes(row["salt"]), algorithm=algo_tag)
            if hmac.compare_digest(candidate_hash, bytes(row["password_hash"])):
                return True, row["created_at"]
        return False, None

    def save_password(self, password: str, username: str = "default", allow_reuse: bool = False) -> HistoryEntry:
        """Hash and save a password to history. Raises ValueError if reused unless allow_reuse=True."""
        if not password:
            raise ValueError("Cannot save an empty password.")

        if not allow_reuse:
            reused, created_at = self.is_reused(password, username=username)
            if reused:
                raise ValueError(f"Password was previously used on {created_at}.")

        salt = secrets.token_bytes(16)
        algorithm, pwd_hash = _derive_hash(password, salt)
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO password_history (username, algorithm, salt, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, algorithm, salt, pwd_hash, created_at),
            )
            entry_id = int(cursor.lastrowid)

        return HistoryEntry(
            id=entry_id,
            username=username,
            algorithm=algorithm,
            salt_preview=salt.hex()[:12] + "...",
            hash_preview=pwd_hash.hex()[:16] + "...",
            created_at=created_at,
        )

    def list_history(self, username: str = "default") -> list[HistoryEntry]:
        """Return stored password hash metadata (never plaintext) for a user."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, username, algorithm, salt, password_hash, created_at
                FROM password_history
                WHERE username = ?
                ORDER BY id DESC
                """,
                (username,),
            ).fetchall()

        return [
            HistoryEntry(
                id=row["id"],
                username=row["username"],
                algorithm=row["algorithm"],
                salt_preview=bytes(row["salt"]).hex()[:12] + "...",
                hash_preview=bytes(row["password_hash"]).hex()[:16] + "...",
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def clear_history(self, username: str = "default") -> int:
        """Delete stored history for a given user and return deleted row count."""
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM password_history WHERE username = ?",
                (username,),
            )
            return cursor.rowcount
