"""Strict allowlist input validation and SQLi meta-pattern detection."""

from __future__ import annotations

import re

from security import SUPPORTED_HASH_ALGOS

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
TOTP_CODE_RE = re.compile(r"^\d{6}$")

# Patterns used purely for security audit classification / telemetry after allowlist rejection
_SQLI_INDICATORS = (
    re.compile(r"['\";]"),
    re.compile(r"--"),
    re.compile(r"/\*|\*/"),
    re.compile(r"\b(union\s+select|drop\s+table|or\s+['\"]?1['\"]?\s*=\s*['\"]?1|insert\s+into|delete\s+from)\b", re.IGNORECASE),
)


class ValidationError(ValueError):
    """Structured validation error carrying the offending field name."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field
        self.message = message


def detect_sqli_patterns(value: object) -> list[str]:
    """Identify SQL injection meta-patterns for security event logging."""
    if not isinstance(value, str):
        return []
    hits: list[str] = []
    for pattern in _SQLI_INDICATORS:
        match = pattern.search(value)
        if match:
            hits.append(match.group(0))
    return hits


def validate_username(username: object) -> str:
    """Validate username against strict allowlist (3-32 chars: A-Z, a-z, 0-9, _, ., -)."""
    if not isinstance(username, str):
        raise ValidationError("username", "Username must be a string.")
    if username != username.strip():
        raise ValidationError("username", "Username must not contain leading or trailing spaces.")
    if "--" in username or ".." in username:
        raise ValidationError("username", "Username contains disallowed character sequence.")
    if not USERNAME_RE.fullmatch(username):
        raise ValidationError(
            "username",
            "Username must be 3-32 characters using only letters, digits, '_', '.', or '-'.",
        )
    return username


def validate_email(email: object) -> str:
    """Validate and normalize an email address."""
    if not isinstance(email, str):
        raise ValidationError("email", "Email must be a string.")
    cleaned = email.strip()
    if not cleaned or len(cleaned) > 254:
        raise ValidationError("email", "Email must be between 1 and 254 characters.")
    if any(ch.isspace() for ch in cleaned):
        raise ValidationError("email", "Email must not contain whitespace.")
    if any(seq in cleaned for seq in ("'", '"', ";", "--", "/*", "*/")):
        raise ValidationError("email", "Email contains disallowed characters.")
    if not EMAIL_RE.fullmatch(cleaned):
        raise ValidationError("email", "Please enter a valid email address.")
    local, domain = cleaned.rsplit("@", 1)
    if len(local) > 64 or domain.startswith("-") or domain.endswith("-"):
        raise ValidationError("email", "Please enter a valid email address.")
    return f"{local}@{domain.lower()}"


def validate_password(password: object, hash_algo: str = "argon2id") -> str:
    """Enforce strong password policy (min 8 chars, upper, lower, digit, symbol)."""
    if not isinstance(password, str):
        raise ValidationError("password", "Password must be a string.")
    if "\x00" in password:
        raise ValidationError("password", "Password contains invalid null byte.")
    if len(password) < 8:
        raise ValidationError("password", "Password must be at least 8 characters long.")
    if len(password) > 128:
        raise ValidationError("password", "Password must not exceed 128 characters.")
    if hash_algo == "bcrypt" and len(password.encode("utf-8")) > 72:
        raise ValidationError("password", "Password exceeds bcrypt's 72-byte limit.")

    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_symbol = any(not ch.isalnum() and not ch.isspace() for ch in password)

    missing = []
    if not has_upper:
        missing.append("uppercase letter")
    if not has_lower:
        missing.append("lowercase letter")
    if not has_digit:
        missing.append("digit")
    if not has_symbol:
        missing.append("symbol")
    if missing:
        raise ValidationError(
            "password",
            "Password must include at least one " + ", ".join(missing) + ".",
        )
    return password


def validate_hash_algo(algo: object) -> str:
    """Validate requested password hashing algorithm."""
    if algo is None or algo == "":
        return "argon2id"
    if not isinstance(algo, str):
        raise ValidationError("hash_algo", "Hash algorithm must be a string.")
    normalized = algo.strip().lower()
    if normalized not in SUPPORTED_HASH_ALGOS:
        raise ValidationError("hash_algo", "Hash algorithm must be 'argon2id' or 'bcrypt'.")
    return normalized


def validate_totp_code(code: object) -> str:
    """Validate a 6-digit TOTP verification code."""
    if not isinstance(code, str):
        raise ValidationError("code", "TOTP code must be a 6-digit string.")
    cleaned = code.strip()
    if not TOTP_CODE_RE.fullmatch(cleaned):
        raise ValidationError("code", "TOTP code must be exactly 6 numeric digits.")
    return cleaned
