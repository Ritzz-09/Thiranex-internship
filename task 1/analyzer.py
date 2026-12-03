"""Core password strength evaluation engine.

Evaluates passwords across length, character complexity, entropy,
and uniqueness/pattern checks (common passwords, repeats, sequences,
keyboard walks, and character diversity).
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field


COMMON_PASSWORDS: frozenset[str] = frozenset({
    "123456", "password", "12345678", "qwerty", "123456789", "12345",
    "1234", "111111", "1234567", "dragon", "123123", "baseball", "abc123",
    "football", "monkey", "letmein", "shadow", "master", "666666", "qwertyuiop",
    "123321", "mustang", "1234567890", "michael", "654321", "superman",
    "1qaz2wsx", "7777777", "121212", "000000", "qazwsx", "123qwe",
    "killer", "trustno1", "jordan", "jennifer", "zxcvbnm", "asdfgh",
    "hunter", "buster", "soccer", "harley", "batman", "andrew", "tigger",
    "sunshine", "iloveyou", "2000", "charlie", "robert", "thomas", "hockey",
    "ranger", "daniel", "starwars", "klaster", "112233", "george", "computer",
    "michelle", "jessica", "pepper", "1111", "zxcvbn", "555555", "11111111",
    "131313", "freedom", "777777", "pass", "maggie", "159753", "aaaaaa",
    "ginger", "princess", "joshua", "cheese", "amanda", "summer", "love",
    "ashley", "nicole", "chelsea", "biteme", "matthew", "access", "yankees",
    "987654321", "dallas", "austin", "thunder", "taylor", "matrix", "admin",
    "admin123", "root", "toor", "guest", "welcome", "welcome1", "password1",
    "password123", "passw0rd", "p@ssword", "p@ssw0rd", "qwerty123", "letmein1",
    "changeme", "default", "secret", "test", "testing", "1234abcd", "abcd1234",
})

KEYBOARD_ROWS: tuple[str, ...] = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "!@#$%^&*()",
)

LEET_MAP = str.maketrans({
    "@": "a", "4": "a", "8": "b", "3": "e", "1": "i", "!": "i",
    "0": "o", "$": "s", "5": "s", "7": "t", "+": "t", "2": "z",
})


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str


@dataclass
class AnalysisResult:
    score: int
    strength: str
    length: int
    entropy_bits: float
    pool_size: int
    unique_chars: int
    uniqueness_ratio: float
    crack_times: dict[str, str]
    checks: list[CheckResult] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)


def _format_duration(seconds: float) -> str:
    if seconds < 1:
        return "Instant (< 1 second)"
    units = [
        ("century", 60 * 60 * 24 * 365.25 * 100),
        ("year", 60 * 60 * 24 * 365.25),
        ("day", 60 * 60 * 24),
        ("hour", 60 * 60),
        ("minute", 60),
        ("second", 1),
    ]
    for label, unit_seconds in units:
        if seconds >= unit_seconds:
            val = seconds / unit_seconds
            if val >= 1e9:
                plural = "centuries" if label == "century" else f"{label}s"
                return f">{val:.1e} {plural}"
            rounded = int(round(val))
            plural = "centuries" if label == "century" and rounded != 1 else (
                f"{label}s" if rounded != 1 else label
            )
            return f"~{rounded:,} {plural}"
    return "Instant"


def _has_repeated_runs(password: str, min_run: int = 3) -> bool:
    return bool(re.search(rf"(.)\1{{{min_run - 1},}}", password))


def _has_sequence(password: str, seq_len: int = 4) -> bool:
    lower = password.lower()
    if len(lower) < seq_len:
        return False

    # Check ASCII ascending/descending sequences (e.g., abcd, 1234, dcba, 4321)
    for i in range(len(lower) - seq_len + 1):
        chunk = lower[i : i + seq_len]
        diffs = [ord(chunk[j + 1]) - ord(chunk[j]) for j in range(seq_len - 1)]
        if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
            return True

    # Check keyboard row walks
    for row in KEYBOARD_ROWS:
        rev_row = row[::-1]
        for i in range(len(row) - seq_len + 1):
            sub = row[i : i + seq_len]
            rev_sub = rev_row[i : i + seq_len]
            if sub in lower or rev_sub in lower:
                return True
    return False


def _matches_common_or_leet(password: str) -> tuple[bool, str]:
    lower = password.lower().strip()
    if lower in COMMON_PASSWORDS:
        return True, "Matches a known common password"
    deleet = lower.translate(LEET_MAP)
    if deleet in COMMON_PASSWORDS:
        return True, "Closely resembles a common password via simple character substitution"
    stripped = re.sub(r"[\d!@#$%^&*_+\-=]+$", "", lower)
    if stripped and len(stripped) >= 4 and stripped in COMMON_PASSWORDS:
        return True, "Based on a common password with trailing digits/symbols"
    return False, ""


def _calculate_entropy(password: str, pool_size: int) -> float:
    if not password or pool_size <= 0:
        return 0.0
    # Base pool entropy scaled down slightly for low character uniqueness
    unique_ratio = len(set(password)) / len(password)
    raw_entropy = len(password) * math.log2(pool_size)
    # Shannon entropy per character as a reality check against repetition
    counts: dict[str, int] = {}
    for ch in password:
        counts[ch] = counts.get(ch, 0) + 1
    shannon_per_char = -sum(
        (c / len(password)) * math.log2(c / len(password))
        for c in counts.values()
    )
    effective = raw_entropy * (0.55 + 0.45 * unique_ratio)
    shannon_floor = shannon_per_char * len(password)
    return round(min(raw_entropy, max(effective, shannon_floor)), 2)


def analyze_password(password: str) -> AnalysisResult:
    """Analyze a password and return structured strength metrics and advice."""
    if not password:
        return AnalysisResult(
            score=0,
            strength="Very Weak",
            length=0,
            entropy_bits=0.0,
            pool_size=0,
            unique_chars=0,
            uniqueness_ratio=0.0,
            crack_times={
                "online_throttled": "Instant",
                "offline_slow_hash": "Instant",
                "offline_fast_gpu": "Instant",
            },
            checks=[CheckResult("Non-empty", False, "Password cannot be empty")],
            warnings=["No password entered."],
            recommendations=["Enter a password of at least 12 characters."],
        )

    length = len(password)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_special:
        pool_size += 32

    unique_chars = len(set(password))
    uniqueness_ratio = round(unique_chars / length, 2)
    entropy_bits = _calculate_entropy(password, pool_size)

    checks: list[CheckResult] = []
    warnings: list[str] = []
    recommendations: list[str] = []

    score = 0

    # 1. Length scoring (up to 35 points)
    if length >= 16:
        score += 35
        checks.append(CheckResult("Length (16+ chars)", True, f"{length} characters (excellent)"))
    elif length >= 12:
        score += 28
        checks.append(CheckResult("Length (12+ chars)", True, f"{length} characters (good)"))
    elif length >= 8:
        score += 15
        checks.append(CheckResult("Length (8+ chars)", True, f"{length} characters (minimum met; 12+ recommended)"))
        recommendations.append("Increase length to at least 12–16 characters.")
    else:
        score += max(0, length * 1)
        checks.append(CheckResult("Length (8+ chars)", False, f"Only {length} characters (too short)"))
        warnings.append("Short passwords can be brute-forced quickly.")
        recommendations.append("Use at least 12 characters (16+ is ideal).")

    # 2. Complexity scoring (up to 30 points)
    classes_present = sum([has_lower, has_upper, has_digit, has_special])
    score += classes_present * 7 + (2 if classes_present == 4 else 0)

    checks.append(CheckResult("Lowercase letters", has_lower, "Included" if has_lower else "Missing a-z"))
    checks.append(CheckResult("Uppercase letters", has_upper, "Included" if has_upper else "Missing A-Z"))
    checks.append(CheckResult("Digits", has_digit, "Included" if has_digit else "Missing 0-9"))
    checks.append(CheckResult("Special characters", has_special, "Included" if has_special else "Missing symbols (!@#$...)"))

    if not has_lower:
        recommendations.append("Add lowercase letters (a-z).")
    if not has_upper:
        recommendations.append("Add uppercase letters (A-Z).")
    if not has_digit:
        recommendations.append("Add numbers (0-9).")
    if not has_special:
        recommendations.append("Add special characters (e.g., !, @, #, $, %).")

    # 3. Uniqueness & Pattern checks (up to 35 points)
    uniqueness_score = 35

    is_common, common_reason = _matches_common_or_leet(password)
    if is_common:
        uniqueness_score -= 30
        checks.append(CheckResult("Not a common password", False, common_reason))
        warnings.append(common_reason + ".")
        recommendations.append("Avoid dictionary words, common passwords, and predictable l33t substitutions.")
    else:
        checks.append(CheckResult("Not a common password", True, "Not found in common-password list"))

    has_repeats = _has_repeated_runs(password)
    if has_repeats:
        uniqueness_score -= 10
        checks.append(CheckResult("No repeated runs", False, "Contains 3+ identical consecutive characters"))
        warnings.append("Repeated characters reduce effective randomness.")
        recommendations.append("Avoid repeating the same character multiple times in a row.")
    else:
        checks.append(CheckResult("No repeated runs", True, "No excessive character repetition"))

    has_seq = _has_sequence(password)
    if has_seq:
        uniqueness_score -= 12
        checks.append(CheckResult("No predictable sequences", False, "Contains sequential letters, digits, or keyboard walks"))
        warnings.append("Sequential patterns (like '1234', 'abcd', or 'qwerty') are guessed early by crackers.")
        recommendations.append("Avoid keyboard walks and sequential characters.")
    else:
        checks.append(CheckResult("No predictable sequences", True, "No obvious sequences or keyboard walks"))

    if length >= 6 and uniqueness_ratio < 0.55:
        uniqueness_score -= 8
        checks.append(CheckResult("Character diversity", False, f"Low uniqueness ({unique_chars}/{length} unique chars)"))
        warnings.append("Too many repeated characters across the password.")
        recommendations.append("Use more distinct characters instead of repeating a small subset.")
    else:
        checks.append(CheckResult("Character diversity", True, f"{unique_chars}/{length} unique characters ({int(uniqueness_ratio * 100)}%)"))

    # Year pattern check (e.g. 1980-2039)
    if re.search(r"(19\d{2}|20[0-3]\d)", password):
        uniqueness_score -= 5
        warnings.append("Contains a year-like number (e.g., birth year or current year), which attackers target.")
        recommendations.append("Avoid dates or years inside passwords.")

    score += max(0, uniqueness_score)

    # Cap score if common password or too short
    if is_common:
        score = min(score, 20)
    elif length < 8:
        score = min(score, 39)

    score = max(0, min(100, score))

    if score >= 85:
        strength = "Very Strong"
    elif score >= 65:
        strength = "Strong"
    elif score >= 45:
        strength = "Fair"
    elif score >= 25:
        strength = "Weak"
    else:
        strength = "Very Weak"

    # Estimated crack times based on effective entropy (average case = 2^(entropy-1))
    effective_bits = entropy_bits if not is_common else min(entropy_bits, 14.0)
    guesses = 2 ** max(0.0, effective_bits - 1.0)
    crack_times = {
        "online_throttled": _format_duration(guesses / 10.0),          # ~10 guesses/sec
        "offline_slow_hash": _format_duration(guesses / 1e4),          # ~10k guesses/sec (scrypt/bcrypt)
        "offline_fast_gpu": _format_duration(guesses / 1e10),          # ~10B guesses/sec (unsalted/fast hash)
    }

    return AnalysisResult(
        score=score,
        strength=strength,
        length=length,
        entropy_bits=entropy_bits,
        pool_size=pool_size,
        unique_chars=unique_chars,
        uniqueness_ratio=uniqueness_ratio,
        crack_times=crack_times,
        checks=checks,
        warnings=warnings,
        recommendations=recommendations,
    )
