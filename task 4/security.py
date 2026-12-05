"""Cryptographic primitives for password hashing, session/CSRF tokens, and TOTP 2FA."""

from __future__ import annotations

import hashlib
import secrets
from typing import Literal

import argon2
import bcrypt
import pyotp
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

HashAlgorithm = Literal["argon2id", "bcrypt"]
SUPPORTED_HASH_ALGOS: tuple[str, ...] = ("argon2id", "bcrypt")

# Explicitly configure Argon2id (hybrid resistance against GPU & side-channel attacks)
_ARGON2_HASHER = argon2.PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=argon2.Type.ID,
)

BCRYPT_ROUNDS = 12
TOTP_ISSUER = "ThiranexSecureAuth"


def hash_password(password: str, algo: str = "argon2id") -> tuple[str, str]:
    """Hash a plaintext password using Argon2id (default) or bcrypt.

    Returns a tuple of ``(encoded_hash, normalized_algo)``.
    """
    normalized = algo.strip().lower()
    if normalized not in SUPPORTED_HASH_ALGOS:
        raise ValueError(f"Unsupported hash algorithm: {algo!r}")

    if normalized == "argon2id":
        return _ARGON2_HASHER.hash(password), "argon2id"

    password_bytes = password.encode("utf-8")
    if len(password_bytes) > 72:
        raise ValueError("bcrypt passwords must be at most 72 UTF-8 bytes")
    digest = bcrypt.hashpw(password_bytes, bcrypt.gensalt(rounds=BCRYPT_ROUNDS))
    return digest.decode("utf-8"), "bcrypt"


def verify_password(password: str, password_hash: str, algo: str | None = None) -> bool:
    """Verify a plaintext password against a stored Argon2id or bcrypt hash."""
    if not password or not password_hash:
        return False

    detected = (algo or "").strip().lower()
    if not detected:
        if password_hash.startswith("$argon2id$"):
            detected = "argon2id"
        elif password_hash.startswith(("$2a$", "$2b$", "$2y$")):
            detected = "bcrypt"
        else:
            return False

    if detected == "argon2id":
        try:
            return bool(_ARGON2_HASHER.verify(password_hash, password))
        except (VerifyMismatchError, InvalidHashError, VerificationError, ValueError):
            return False

    if detected == "bcrypt":
        try:
            password_bytes = password.encode("utf-8")
            if len(password_bytes) > 72:
                return False
            return bool(bcrypt.checkpw(password_bytes, password_hash.encode("utf-8")))
        except ValueError:
            return False

    return False


def mask_password_hash(password_hash: str) -> str:
    """Return a safe, non-sensitive prefix of a stored password hash for inspection."""
    if not password_hash:
        return ""
    if password_hash.startswith("$argon2"):
        # e.g. $argon2id$v=19$m=65536,t=3,p=2$...
        parts = password_hash.split("$")
        if len(parts) >= 4:
            return f"${parts[1]}${parts[2]}${parts[3]}$<redacted>"
        return "$argon2id$<redacted>"
    if password_hash.startswith(("$2a$", "$2b$", "$2y$")):
        # e.g. $2b$12$<redacted>
        parts = password_hash.split("$")
        if len(parts) >= 3:
            return f"${parts[1]}${parts[2]}$<redacted>"
        return "$2b$<redacted>"
    return "<redacted>"


def generate_session_token() -> str:
    """Generate a 256-bit URL-safe cryptographically random session token."""
    return secrets.token_urlsafe(32)


def generate_csrf_token() -> str:
    """Generate a 256-bit URL-safe cryptographically random CSRF token."""
    return secrets.token_urlsafe(32)


def hash_token(raw_token: str) -> str:
    """Compute the hex SHA-256 digest of a raw session or pending-2FA token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def constant_time_equals(expected: str, provided: str) -> bool:
    """Compare two secrets in constant time to prevent timing side-channels."""
    if not isinstance(expected, str) or not isinstance(provided, str):
        return False
    return secrets.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


def generate_totp_secret() -> str:
    """Generate a random Base32 secret compatible with RFC 6238 authenticator apps."""
    return pyotp.random_base32()


def get_totp_uri(secret: str, username: str, issuer: str = TOTP_ISSUER) -> str:
    """Build an ``otpauth://totp/...`` provisioning URI for QR enrollment."""
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=username, issuer_name=issuer)


def verify_totp_code(secret: str, code: str, valid_window: int = 1) -> bool:
    """Verify a 6-digit RFC 6238 TOTP code with ``valid_window=1`` tolerance."""
    if not secret or not isinstance(code, str):
        return False
    cleaned = code.strip()
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False
    totp = pyotp.TOTP(secret)
    return bool(totp.verify(cleaned, valid_window=valid_window))
