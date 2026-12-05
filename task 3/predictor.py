"""Inference module for classifying emails as Phishing or Safe."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from features import FEATURE_NAMES, extract_email_features

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "model" / "phishing_model.joblib"
REPORT_PATH = BASE_DIR / "artifacts" / "evaluation_report.json"

SAMPLE_EMAILS: dict[str, dict[str, str]] = {
    "phishing": {
        "name": "Phishing: Urgent Bank Suspension & @ Spoofing",
        "subject": "URGENT: Your Chase Account Has Been Suspended!",
        "sender": "Chase Fraud Prevention <alerts@chase-verify-portal.xyz>",
        "body": (
            "Dear Customer, Unusual activity was detected on your Chase checking account. "
            "Your online banking access has been restricted. Verify your password, PIN, and credit card "
            "within 24 hours at https://chase.com@chase-verify-portal.xyz/unlock or "
            "http://192.168.14.88/chase/login to prevent permanent account closure!"
        ),
    },
    "phishing_cred": {
        "name": "Phishing: Microsoft 365 Password Expiry & Shortener",
        "subject": "Action Required: Corporate Microsoft 365 Password Expires Today",
        "sender": "IT Helpdesk <support@o365-auth-renewal.top>",
        "body": (
            "Your corporate SSO credentials expire in 2 hours. Confirm your login and MFA passcode "
            "immediately via https://bit.ly/o365-sso-renew to avoid mailbox deactivation."
        ),
    },
    "phishing_invoice": {
        "name": "Phishing: HTML Form Lure & Overdue Invoice",
        "subject": "OVERDUE INVOICE #INV-99214 - Immediate Wire Transfer Required",
        "sender": "Vendor Billing <accounts@global-wire-pay.ru>",
        "body": (
            "<html><body><p>Your invoice of $12,400 is overdue. Log in immediately to confirm wire routing:</p>"
            "<form action='http://global-wire-pay.ru/login.php'>"
            "<input type='password' name='pwd'/></form>"
            "<a href='http://global-wire-pay.ru/invoice'>Click Here to Pay Now</a></body></html>"
        ),
    },
    "safe": {
        "name": "Safe: GitHub Pull Request Notification",
        "subject": "[acme/security-tools] Pull request #128 merged by @maya-lin",
        "sender": "GitHub <notifications@github.com>",
        "body": (
            "Merged #128 into main: Add unit tests for URL domain extraction and TF-IDF pipeline. "
            "Review the commit diff and CI test logs at https://github.com/acme/security-tools/pull/128."
        ),
    },
    "safe_receipt": {
        "name": "Safe: Amazon Order Shipped Receipt",
        "subject": "Your Amazon.com order #112-8840192-3310294 has shipped",
        "sender": "Amazon.com <shipment-tracking@amazon.com>",
        "body": (
            "Hello Alex, your order containing 'Keychron K2 Mechanical Keyboard' has shipped and is "
            "scheduled to arrive Friday by 8 PM. View tracking details in Your Orders at "
            "https://www.amazon.com/gp/your-account/order-details."
        ),
    },
    "safe_hr": {
        "name": "Safe: Internal HR Town Hall Memo",
        "subject": "All-Hands Town Hall Recording & Q2 Holiday Calendar",
        "sender": "People Operations <people@acme-tech.com>",
        "body": (
            "Hi team, thank you for joining yesterday's Town Hall! The recording and updated 2026 "
            "company holiday calendar are posted on our internal intranet at "
            "https://intranet.acme-tech.com/townhall."
        ),
    },
}


def get_evaluation_report(report_path: Path = REPORT_PATH) -> dict[str, Any] | None:
    """Load saved evaluation metrics JSON if available."""
    if not report_path.exists():
        return None
    return json.loads(report_path.read_text(encoding="utf-8"))


class PhishingPredictor:
    """Wrapper around the trained Scikit-learn phishing detection pipeline."""

    def __init__(self, model_path: Path | str = MODEL_PATH) -> None:
        self.model_path = Path(model_path)
        self._pipeline: Any = None

    @property
    def pipeline(self) -> Any:
        if self._pipeline is None:
            if not self.model_path.exists():
                raise FileNotFoundError(
                    f"Trained model not found at {self.model_path}. Run train.py first."
                )
            self._pipeline = joblib.load(self.model_path)
        return self._pipeline

    def _compute_model_contributions(
        self, df_row: pd.DataFrame, top_k: int = 8
    ) -> list[dict[str, Any]]:
        """Compute per-sample feature contributions when linear weights are available."""
        union = self.pipeline.named_steps["features"]
        clf = self.pipeline.named_steps["clf"]

        weights: np.ndarray | None = None
        if hasattr(clf, "coef_"):
            weights = np.asarray(clf.coef_[0], dtype=float)
        elif hasattr(clf, "calibrated_classifiers_"):
            coefs = [
                np.asarray(c.estimator.coef_[0], dtype=float)
                for c in clf.calibrated_classifiers_
                if getattr(c, "estimator", None) is not None and hasattr(c.estimator, "coef_")
            ]
            if coefs:
                weights = np.mean(coefs, axis=0)

        if weights is None:
            return []

        transformed = union.transform(df_row)
        vec = transformed.toarray()[0] if hasattr(transformed, "toarray") else np.asarray(transformed)[0]
        contribs = vec * weights

        tfidf_vec = union.named_transformers["tfidf"].named_steps["vectorizer"]
        names = [f"[STRUCT] {n}" for n in FEATURE_NAMES] + [
            f"[TEXT] {t}" for t in tfidf_vec.get_feature_names_out()
        ]

        # Focus on non-zero transformed values or significant structural contributions
        indices = [i for i in range(len(contribs)) if abs(contribs[i]) > 1e-4]
        indices.sort(key=lambda i: abs(contribs[i]), reverse=True)

        results: list[dict[str, Any]] = []
        for idx in indices[:top_k]:
            val = float(contribs[idx])
            results.append(
                {
                    "feature": names[idx],
                    "contribution": round(val, 4),
                    "direction": "Phishing" if val >= 0 else "Safe",
                }
            )
        return results

    @staticmethod
    def _build_indicators(
        label: str, numeric: dict[str, float], details: dict[str, Any]
    ) -> list[dict[str, str]]:
        """Build clear, human-readable indicators explaining the email classification."""
        indicators: list[dict[str, str]] = []

        if numeric["ip_url_count"] > 0:
            indicators.append(
                {
                    "severity": "danger",
                    "signal": f"IP-literal URL detected: {', '.join(details['ip_urls'][:2])}",
                }
            )
        if numeric["at_in_url_count"] > 0:
            indicators.append(
                {
                    "severity": "danger",
                    "signal": f"@ symbol credential/host spoofing in URL: {', '.join(details['at_urls'][:2])}",
                }
            )
        if numeric["suspicious_tld_count"] > 0:
            indicators.append(
                {
                    "severity": "danger",
                    "signal": f"Suspicious TLD in URL(s): {', '.join(details['suspicious_tld_urls'][:2])}",
                }
            )
        if details.get("sender_suspicious_tld"):
            indicators.append(
                {
                    "severity": "danger",
                    "signal": f"Sender uses high-risk TLD domain: {details['sender_domain']}",
                }
            )
        if numeric["url_shortener_count"] > 0:
            indicators.append(
                {
                    "severity": "warn",
                    "signal": f"URL shortener obscures destination: {', '.join(details['shortener_urls'][:2])}",
                }
            )
        if numeric["http_only_url_count"] > 0:
            indicators.append(
                {
                    "severity": "warn",
                    "signal": f"Unencrypted HTTP-only link(s) detected ({int(numeric['http_only_url_count'])})",
                }
            )
        if numeric["sender_link_mismatch"] > 0:
            indicators.append(
                {
                    "severity": "warn",
                    "signal": (
                        f"Sender domain ({details['sender_domain'] or 'unknown'}) differs from link domain(s): "
                        f"{', '.join(details['mismatched_domains'][:3])}"
                    ),
                }
            )
        if numeric["urgency_keyword_count"] > 0:
            indicators.append(
                {
                    "severity": "warn",
                    "signal": (
                        f"Urgency / fear-inducing phrases ({int(numeric['urgency_keyword_count'])}): "
                        f"{', '.join(details['urgency_keywords'][:4])}"
                    ),
                }
            )
        if numeric["financial_credential_keyword_count"] > 0:
            indicators.append(
                {
                    "severity": "warn",
                    "signal": (
                        f"Credential / financial lure terms ({int(numeric['financial_credential_keyword_count'])}): "
                        f"{', '.join(details['financial_keywords'][:4])}"
                    ),
                }
            )
        if numeric["html_tag_count"] > 0:
            indicators.append(
                {
                    "severity": "warn",
                    "signal": f"Embedded HTML markup/form tags detected ({int(numeric['html_tag_count'])} tags)",
                }
            )

        if label == "Safe" and not any(i["severity"] == "danger" for i in indicators):
            if numeric["url_count"] > 0 and numeric["http_only_url_count"] == 0 and numeric["sender_link_mismatch"] == 0:
                indicators.insert(
                    0,
                    {
                        "severity": "ok",
                        "signal": (
                            f"HTTPS link(s) match sender domain ({details['sender_domain']})"
                        ),
                    },
                )
            if numeric["urgency_keyword_count"] == 0 and numeric["financial_credential_keyword_count"] == 0:
                indicators.append(
                    {
                        "severity": "ok",
                        "signal": "No urgency lures or credential-harvesting keywords detected",
                    }
                )
            if (
                numeric["ip_url_count"] == 0
                and numeric["suspicious_tld_count"] == 0
                and numeric["url_shortener_count"] == 0
                and numeric["at_in_url_count"] == 0
            ):
                indicators.append(
                    {
                        "severity": "ok",
                        "signal": "No IP-literal URLs, suspicious TLDs, shorteners, or @ spoofing",
                    }
                )

        if not indicators:
            indicators.append(
                {
                    "severity": "ok" if label == "Safe" else "warn",
                    "signal": f"Classified primarily via TF-IDF lexical patterns ({label})",
                }
            )
        return indicators

    def predict(self, subject: str, sender: str, body: str) -> dict[str, Any]:
        """Classify an email and return verdict, probabilities, features, and indicators."""
        df_row = pd.DataFrame(
            [{"subject": subject or "", "sender": sender or "", "body": body or ""}]
        )
        probs = self.pipeline.predict_proba(df_row)[0]
        safe_prob = float(probs[0])
        phish_prob = float(probs[1])

        label = "Phishing" if phish_prob >= 0.5 else "Safe"
        confidence = round(max(safe_prob, phish_prob) * 100.0, 2)

        if phish_prob >= 0.80:
            risk_level = "High Risk"
        elif phish_prob >= 0.50:
            risk_level = "Medium Risk"
        elif phish_prob >= 0.25:
            risk_level = "Low-Moderate Risk"
        else:
            risk_level = "Low Risk"

        extracted = extract_email_features(subject, sender, body)
        numeric = extracted["numeric"]
        details = extracted["details"]

        return {
            "label": label,
            "confidence": confidence,
            "phishing_probability": round(phish_prob * 100.0, 2),
            "safe_probability": round(safe_prob * 100.0, 2),
            "risk_level": risk_level,
            "features": numeric,
            "details": details,
            "top_indicators": self._build_indicators(label, numeric, details),
            "model_contributions": self._compute_model_contributions(df_row, top_k=8),
        }


def predict_email(
    subject: str, sender: str, body: str, model_path: Path | str = MODEL_PATH
) -> dict[str, Any]:
    """Convenience function to classify a single email."""
    return PhishingPredictor(model_path=model_path).predict(subject, sender, body)
