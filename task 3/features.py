"""Feature extraction and Scikit-learn transformers for Phishing Email Detection."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

FEATURE_NAMES: tuple[str, ...] = (
    "url_count",
    "ip_url_count",
    "suspicious_tld_count",
    "url_shortener_count",
    "at_in_url_count",
    "max_url_length",
    "http_only_url_count",
    "sender_link_mismatch",
    "urgency_keyword_count",
    "financial_credential_keyword_count",
    "exclamation_count",
    "uppercase_ratio",
    "digit_ratio",
    "html_tag_count",
    "body_length",
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "xyz",
        "tk",
        "top",
        "ru",
        "pw",
        "cc",
        "click",
        "buzz",
        "club",
        "work",
        "online",
        "icu",
        "gq",
        "ml",
        "cf",
        "ga",
        "info",
        "bid",
        "loan",
        "win",
        "vip",
        "zip",
    }
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "rb.gy",
        "cutt.ly",
        "shorturl.at",
        "tiny.cc",
        "buff.ly",
        "soo.gd",
        "rebrand.ly",
    }
)

URGENCY_KEYWORDS: tuple[str, ...] = (
    "urgent",
    "immediately",
    "suspended",
    "suspend",
    "verify your account",
    "verify your",
    "action required",
    "unauthorized",
    "expire",
    "expires",
    "expired",
    "within 24 hours",
    "within 12 hours",
    "within 48 hours",
    "locked",
    "restricted",
    "compromised",
    "security alert",
    "confirm your identity",
    "click below",
    "click here",
    "final warning",
    "final notice",
    "deactivated",
    "disabled",
    "frozen",
    "failure to",
    "reactivate",
    "disconnection",
)

FINANCIAL_CREDENTIAL_KEYWORDS: tuple[str, ...] = (
    "password",
    "passcode",
    "login",
    "log in",
    "sign in",
    "credentials",
    "ssn",
    "social security",
    "bank",
    "wire transfer",
    "invoice",
    "payment",
    "billing",
    "credit card",
    "debit card",
    "cvv",
    "pin",
    "routing number",
    "account number",
    "refund",
    "tax",
    "wallet",
    "crypto",
    "seed phrase",
    "otp",
    "2fa",
    "mfa",
    "direct deposit",
)

# Multi-label public suffixes where registrable domain uses 3 labels
MULTI_PART_SUFFIXES: frozenset[str] = frozenset(
    {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.jp", "co.in", "com.br"}
)

URL_REGEX = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
EMAIL_REGEX = re.compile(r"[\w.+-]+@([\w.-]+\.[a-zA-Z]{2,})")
HTML_TAG_REGEX = re.compile(r"<\s*/?\s*[a-zA-Z][a-zA-Z0-9]*(?:\s+[^<>]*)?>")


def _clean_url(raw_url: str) -> str:
    """Strip trailing sentence punctuation from a matched URL."""
    url = raw_url.rstrip(".,;:!?\"'")
    while url.endswith(")") and url.count(")") > url.count("("):
        url = url[:-1]
    return url


def _is_ip_address(host: str) -> bool:
    """Return True if host is an IPv4 or IPv6 literal."""
    if not host:
        return False
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _base_domain(domain: str) -> str:
    """Extract the registrable base domain (e.g. 'mail.google.com' -> 'google.com')."""
    host = domain.lower().strip(".")
    if not host or _is_ip_address(host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def extract_sender_domain(sender: str) -> str:
    """Extract the email domain from a sender header string."""
    match = EMAIL_REGEX.search(sender or "")
    return match.group(1).lower() if match else ""


def extract_urls(text: str) -> list[str]:
    """Extract normalized URLs from email text."""
    seen: list[str] = []
    for match in URL_REGEX.findall(text or ""):
        cleaned = _clean_url(match)
        if cleaned:
            seen.append(cleaned)
    return seen


def _count_keyword_matches(text_lower: str, keywords: Sequence[str]) -> list[str]:
    """Return matched keywords/phrases using word-boundary matching."""
    matched: list[str] = []
    for kw in keywords:
        pattern = r"\b" + re.escape(kw) + r"\b"
        if re.search(pattern, text_lower):
            matched.append(kw)
    return matched


def extract_email_features(subject: str, sender: str, body: str) -> dict[str, Any]:
    """Extract explicit numeric features and human-readable breakdowns from an email."""
    subj = str(subject or "")
    snd = str(sender or "")
    bdy = str(body or "")
    combined = f"{subj}\n{bdy}"
    combined_lower = f"{subj}\n{snd}\n{bdy}".lower()

    urls = extract_urls(combined)
    sender_domain = extract_sender_domain(snd)
    sender_base = _base_domain(sender_domain)

    ip_urls: list[str] = []
    suspicious_tld_urls: list[str] = []
    shortener_urls: list[str] = []
    at_urls: list[str] = []
    http_only_urls: list[str] = []
    link_domains: list[str] = []
    mismatched_domains: list[str] = []
    max_url_len = 0

    for url in urls:
        max_url_len = max(max_url_len, len(url))
        normalized = url if url.lower().startswith(("http://", "https://")) else f"http://{url}"
        parsed = urlsplit(normalized)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        host = (parsed.hostname or "").lower()

        if url.lower().startswith("http://"):
            http_only_urls.append(url)

        if "@" in netloc:
            at_urls.append(url)

        if _is_ip_address(host):
            ip_urls.append(url)
            link_domains.append(host)
            if sender_base:
                mismatched_domains.append(host)
            continue

        if host:
            link_domains.append(host)
            tld = host.rsplit(".", 1)[-1] if "." in host else ""
            if tld in SUSPICIOUS_TLDS:
                suspicious_tld_urls.append(url)

            base = _base_domain(host)
            if host in URL_SHORTENERS or base in URL_SHORTENERS:
                shortener_urls.append(url)

            if sender_base and base != sender_base:
                mismatched_domains.append(host)
        elif scheme == "http" and url not in http_only_urls:
            http_only_urls.append(url)

    urgency_matches = _count_keyword_matches(combined_lower, URGENCY_KEYWORDS)
    financial_matches = _count_keyword_matches(combined_lower, FINANCIAL_CREDENTIAL_KEYWORDS)

    alpha_chars = [ch for ch in combined if ch.isalpha()]
    upper_chars = [ch for ch in alpha_chars if ch.isupper()]
    digit_chars = [ch for ch in combined if ch.isdigit()]
    html_tags = HTML_TAG_REGEX.findall(bdy)

    uppercase_ratio = round(len(upper_chars) / len(alpha_chars), 4) if alpha_chars else 0.0
    digit_ratio = round(len(digit_chars) / len(combined), 4) if combined else 0.0
    sender_tld = sender_domain.rsplit(".", 1)[-1] if "." in sender_domain else ""

    numeric_features = {
        "url_count": float(len(urls)),
        "ip_url_count": float(len(ip_urls)),
        "suspicious_tld_count": float(len(suspicious_tld_urls)),
        "url_shortener_count": float(len(shortener_urls)),
        "at_in_url_count": float(len(at_urls)),
        "max_url_length": float(max_url_len),
        "http_only_url_count": float(len(http_only_urls)),
        "sender_link_mismatch": 1.0 if mismatched_domains else 0.0,
        "urgency_keyword_count": float(len(urgency_matches)),
        "financial_credential_keyword_count": float(len(financial_matches)),
        "exclamation_count": float(combined.count("!")),
        "uppercase_ratio": float(uppercase_ratio),
        "digit_ratio": float(digit_ratio),
        "html_tag_count": float(len(html_tags)),
        "body_length": float(len(bdy)),
    }

    details = {
        "urls": urls,
        "ip_urls": ip_urls,
        "suspicious_tld_urls": suspicious_tld_urls,
        "shortener_urls": shortener_urls,
        "at_urls": at_urls,
        "http_only_urls": http_only_urls,
        "sender_domain": sender_domain,
        "sender_suspicious_tld": sender_tld in SUSPICIOUS_TLDS,
        "link_domains": sorted(set(link_domains)),
        "mismatched_domains": sorted(set(mismatched_domains)),
        "urgency_keywords": urgency_matches,
        "financial_keywords": financial_matches,
    }

    return {"numeric": numeric_features, "details": details}


def _iter_email_records(X: Any) -> Iterable[tuple[str, str, str]]:
    """Normalize DataFrame, list of dicts, or 2D sequence into (subject, sender, body) tuples."""
    # Avoid hard dependency on pandas at import time while supporting DataFrames cleanly
    if hasattr(X, "iterrows") and hasattr(X, "columns"):
        for _, row in X.iterrows():
            yield (
                str(row.get("subject", "") or ""),
                str(row.get("sender", "") or ""),
                str(row.get("body", "") or ""),
            )
        return

    for item in X:
        if isinstance(item, Mapping):
            yield (
                str(item.get("subject", "") or ""),
                str(item.get("sender", "") or ""),
                str(item.get("body", "") or ""),
            )
        elif isinstance(item, (list, tuple)) and len(item) >= 3:
            yield (str(item[0] or ""), str(item[1] or ""), str(item[2] or ""))
        else:
            yield ("", "", str(item or ""))


class EmailFeatureExtractor(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer extracting 15 numeric URL/keyword/structural features."""

    def __init__(self) -> None:
        self.feature_names_ = list(FEATURE_NAMES)

    def fit(self, X: Any, y: Any = None) -> "EmailFeatureExtractor":
        self.feature_names_ = list(FEATURE_NAMES)
        return self

    def transform(self, X: Any) -> np.ndarray:
        rows: list[list[float]] = []
        for subject, sender, body in _iter_email_records(X):
            extracted = extract_email_features(subject, sender, body)["numeric"]
            rows.append([extracted[name] for name in FEATURE_NAMES])
        return np.asarray(rows, dtype=np.float64)

    def get_feature_names_out(self, input_features: Any = None) -> np.ndarray:
        return np.asarray(FEATURE_NAMES, dtype=object)


class EmailTextCombiner(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer combining subject, sender, and body for TF-IDF."""

    def fit(self, X: Any, y: Any = None) -> "EmailTextCombiner":
        return self

    def transform(self, X: Any) -> list[str]:
        return [
            f"{subject} {sender} {body}".strip()
            for subject, sender, body in _iter_email_records(X)
        ]

    def get_feature_names_out(self, input_features: Any = None) -> np.ndarray:
        return np.asarray(["combined_text"], dtype=object)


def build_feature_union() -> FeatureUnion:
    """Build the combined numeric + TF-IDF FeatureUnion."""
    return FeatureUnion(
        transformer_list=[
            (
                "numeric",
                Pipeline(
                    steps=[
                        ("extract", EmailFeatureExtractor()),
                        ("scale", StandardScaler()),
                    ]
                ),
            ),
            (
                "tfidf",
                Pipeline(
                    steps=[
                        ("combine", EmailTextCombiner()),
                        (
                            "vectorizer",
                            TfidfVectorizer(
                                ngram_range=(1, 2),
                                max_features=3500,
                                sublinear_tf=True,
                                min_df=2,
                                token_pattern=r"(?u)\b[a-zA-Z0-9_@.-]{2,}\b",
                            ),
                        ),
                    ]
                ),
            ),
        ]
    )


def build_pipeline(classifier: Any) -> Pipeline:
    """Wrap a Scikit-learn classifier with the email FeatureUnion pipeline."""
    return Pipeline(
        steps=[
            ("features", build_feature_union()),
            ("clf", classifier),
        ]
    )
