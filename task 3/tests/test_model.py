"""Unit tests for Task 3 — Phishing Email Detection Model."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import pandas as pd

TASK_DIR = Path(__file__).resolve().parents[1]
if str(TASK_DIR) not in sys.path:
    sys.path.insert(0, str(TASK_DIR))

from features import FEATURE_NAMES, EmailFeatureExtractor, extract_email_features  # noqa: E402
from predictor import MODEL_PATH, REPORT_PATH, PhishingPredictor  # noqa: E402
from train import DATA_PATH, train_and_evaluate  # noqa: E402
from web_app import create_server  # noqa: E402


class TestDatasetIntegrity(unittest.TestCase):
    def test_dataset_exists_balanced_and_valid(self) -> None:
        self.assertTrue(DATA_PATH.exists(), f"Missing dataset at {DATA_PATH}")
        df = pd.read_csv(DATA_PATH)
        self.assertGreaterEqual(len(df), 200)
        self.assertEqual(list(df.columns), ["subject", "sender", "body", "label"])
        self.assertFalse(df[["subject", "sender", "body", "label"]].isna().any().any())

        counts = df["label"].value_counts().to_dict()
        self.assertEqual(set(counts.keys()), {"Phishing", "Safe"})
        self.assertGreaterEqual(counts["Phishing"], 100)
        self.assertGreaterEqual(counts["Safe"], 100)


class TestFeatureExtraction(unittest.TestCase):
    def test_url_and_keyword_signals_phishing(self) -> None:
        subject = "URGENT!! Verify your bank password immediately!"
        sender = "Bank Alert <alerts@bank-verify-portal.xyz>"
        body = (
            "<html><body><p>Click http://192.168.10.22/login or "
            "https://chase.com@evil-login.top/auth or https://bit.ly/3xReset "
            "to confirm your credit card and PIN within 24 hours!</p></body></html>"
        )
        extracted = extract_email_features(subject, sender, body)
        num = extracted["numeric"]

        self.assertEqual(num["url_count"], 3.0)
        self.assertEqual(num["ip_url_count"], 1.0)
        self.assertEqual(num["suspicious_tld_count"], 1.0)
        self.assertEqual(num["url_shortener_count"], 1.0)
        self.assertEqual(num["at_in_url_count"], 1.0)
        self.assertEqual(num["http_only_url_count"], 1.0)
        self.assertEqual(num["sender_link_mismatch"], 1.0)
        self.assertGreaterEqual(num["urgency_keyword_count"], 3.0)
        self.assertGreaterEqual(num["financial_credential_keyword_count"], 3.0)
        self.assertGreaterEqual(num["exclamation_count"], 3.0)
        self.assertGreaterEqual(num["html_tag_count"], 4.0)
        self.assertGreater(num["max_url_length"], 20.0)
        self.assertGreater(num["uppercase_ratio"], 0.0)
        self.assertGreater(num["digit_ratio"], 0.0)
        self.assertEqual(num["body_length"], float(len(body)))

    def test_matching_subdomain_and_clean_email(self) -> None:
        subject = "Weekly architecture sync notes"
        sender = "GitHub <notifications@github.com>"
        body = "Read the updated pull request notes at https://docs.github.com/en/pull-requests."
        extracted = extract_email_features(subject, sender, body)
        num = extracted["numeric"]

        self.assertEqual(num["url_count"], 1.0)
        self.assertEqual(num["sender_link_mismatch"], 0.0)
        self.assertEqual(num["http_only_url_count"], 0.0)
        self.assertEqual(num["suspicious_tld_count"], 0.0)
        self.assertEqual(num["urgency_keyword_count"], 0.0)
        self.assertEqual(num["financial_credential_keyword_count"], 0.0)

    def test_sklearn_transformer_output_shape(self) -> None:
        extractor = EmailFeatureExtractor()
        sample_df = pd.DataFrame(
            [
                {"subject": "Hello", "sender": "a@b.com", "body": "Just checking in."},
                {"subject": "URGENT", "sender": "x@y.xyz", "body": "http://10.0.0.1/login password"},
            ]
        )
        matrix = extractor.fit_transform(sample_df)
        self.assertEqual(matrix.shape, (2, len(FEATURE_NAMES)))
        self.assertEqual(list(extractor.get_feature_names_out()), list(FEATURE_NAMES))


class TestTrainingAndPrediction(unittest.TestCase):
    def test_saved_artifacts_and_accuracy_threshold(self) -> None:
        self.assertTrue(MODEL_PATH.exists(), "Serialized model missing")
        self.assertTrue(REPORT_PATH.exists(), "Evaluation report JSON missing")
        report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
        self.assertGreaterEqual(report["metrics"]["accuracy"], 0.90)
        self.assertGreaterEqual(report["metrics"]["f1_score"], 0.90)
        self.assertTrue((TASK_DIR / "artifacts" / "confusion_matrix.png").exists())
        self.assertTrue((TASK_DIR / "artifacts" / "feature_importance.png").exists())

    def test_train_and_evaluate_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            report = train_and_evaluate(
                data_path=DATA_PATH,
                model_path=tmp / "model.joblib",
                artifacts_dir=tmp / "artifacts",
            )
            self.assertGreaterEqual(report["metrics"]["accuracy"], 0.90)
            self.assertTrue((tmp / "model.joblib").exists())
            self.assertTrue((tmp / "artifacts" / "confusion_matrix.png").exists())
            self.assertTrue((tmp / "artifacts" / "feature_importance.png").exists())
            self.assertTrue((tmp / "artifacts" / "evaluation_report.json").exists())

    def test_unseen_phishing_and_safe_emails(self) -> None:
        predictor = PhishingPredictor(MODEL_PATH)

        unseen_phishing = predictor.predict(
            subject="Immediate Action: Confirm Your Corporate SSO Passcode",
            sender="IT Service Desk <helpdesk@corp-sso-alerts.xyz>",
            body=(
                "Your employee SSO token has expired! Log in within 12 hours at "
                "https://sso.company.com@corp-sso-alerts.xyz/login or http://45.133.1.55/auth "
                "to prevent immediate account suspension."
            ),
        )
        self.assertEqual(unseen_phishing["label"], "Phishing")
        self.assertGreaterEqual(unseen_phishing["confidence"], 80.0)
        self.assertGreater(len(unseen_phishing["top_indicators"]), 0)

        unseen_safe = predictor.predict(
            subject="Quarterly Engineering Demo Schedule - Thursday 3 PM",
            sender="Maya Lin <maya.lin@acme-tech.com>",
            body=(
                "Hi everyone, our Q2 demo showcase starts Thursday at 3:00 PM in the main auditorium. "
                "Add your team slides on the intranet at https://intranet.acme-tech.com/demos."
            ),
        )
        self.assertEqual(unseen_safe["label"], "Safe")
        self.assertGreaterEqual(unseen_safe["confidence"], 80.0)


class TestWebEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = create_server(host="127.0.0.1", port=0, model_path=MODEL_PATH)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _get(self, path: str) -> tuple[int, bytes, str]:
        url = f"http://127.0.0.1:{self.port}{path}"
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status, resp.read(), resp.headers.get("Content-Type", "")

    def _post_json(self, path: str, payload: object) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url, data=data, method="POST", headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            with err:
                return err.code, json.loads(err.read().decode("utf-8"))

    def test_dashboard_and_static_artifacts(self) -> None:
        status, body, ctype = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        self.assertIn(b"Phishing Email Detection Dashboard", body)

        status, cm_bytes, cm_type = self._get("/artifacts/confusion_matrix.png")
        self.assertEqual(status, 200)
        self.assertEqual(cm_type, "image/png")
        self.assertTrue(cm_bytes.startswith(b"\x89PNG"))

    def test_metrics_and_samples_endpoints(self) -> None:
        status, raw, _ = self._get("/api/metrics")
        self.assertEqual(status, 200)
        metrics = json.loads(raw.decode("utf-8"))
        self.assertGreaterEqual(metrics["metrics"]["accuracy"], 0.90)

        status, raw_samples, _ = self._get("/api/samples")
        self.assertEqual(status, 200)
        samples = json.loads(raw_samples.decode("utf-8"))
        self.assertGreaterEqual(len(samples["samples"]), 4)

    def test_predict_endpoint_phishing_safe_and_validation(self) -> None:
        status, res_phish = self._post_json(
            "/api/predict",
            {
                "subject": "FINAL WARNING: PayPal Account Suspended",
                "sender": "PayPal Alerts <alerts@pp-verify-desk.top>",
                "body": "Confirm password and credit card at http://185.220.101.5/paypal now!",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(res_phish["prediction"]["label"], "Phishing")

        status, res_safe = self._post_json(
            "/api/predict",
            {
                "subject": "Order #99124 Confirmation",
                "sender": "Bookshop.org <orders@bookshop.org>",
                "body": "Thanks for your order. Track shipping at https://bookshop.org/orders.",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(res_safe["prediction"]["label"], "Safe")

        status, err_body = self._post_json("/api/predict", {"subject": "", "sender": "", "body": ""})
        self.assertEqual(status, 400)
        self.assertIn("error", err_body)


if __name__ == "__main__":
    unittest.main()
