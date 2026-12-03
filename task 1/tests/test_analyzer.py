"""Unit tests for Password Strength Analyzer, Suggester, Storage, and CLI."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

TASK_DIR = Path(__file__).resolve().parents[1]
if str(TASK_DIR) not in sys.path:
    sys.path.insert(0, str(TASK_DIR))

from analyzer import analyze_password
from storage import PasswordHistoryStore
from suggester import generate_passphrase, generate_random_password, suggest_alternatives


class TestAnalyzer(unittest.TestCase):
    def test_empty_password(self) -> None:
        res = analyze_password("")
        self.assertEqual(res.score, 0)
        self.assertEqual(res.strength, "Very Weak")

    def test_common_password_penalized(self) -> None:
        for weak in ("password", "123456", "qwerty", "P@ssw0rd"):
            res = analyze_password(weak)
            self.assertLessEqual(res.score, 25, f"Expected low score for {weak}")
            self.assertIn(res.strength, {"Very Weak", "Weak"})

    def test_sequence_and_repeat_detection(self) -> None:
        seq_res = analyze_password("Abcd1234!xyz")
        self.assertTrue(any(not c.passed and "sequences" in c.name.lower() for c in seq_res.checks))

        rep_res = analyze_password("Aaaabbbb9999!")
        self.assertTrue(any(not c.passed and "repeated" in c.name.lower() for c in rep_res.checks))

    def test_strong_password_scores_high(self) -> None:
        res = analyze_password("K9#mP2!vQx8$zL4@wR")
        self.assertGreaterEqual(res.score, 85)
        self.assertEqual(res.strength, "Very Strong")
        self.assertGreater(res.entropy_bits, 70.0)


class TestSuggester(unittest.TestCase):
    def test_generated_passwords_are_very_strong(self) -> None:
        for pwd in (generate_random_password(16), generate_passphrase(4)):
            res = analyze_password(pwd)
            self.assertGreaterEqual(res.score, 80, f"Generated password scored too low: {pwd} -> {res.score}")

    def test_suggest_alternatives_count_and_uniqueness(self) -> None:
        suggestions = suggest_alternatives("password123", count=3)
        self.assertEqual(len(suggestions), 3)
        passwords = {s.password for s in suggestions}
        self.assertEqual(len(passwords), 3)
        self.assertNotIn("password123", passwords)


class TestStorage(unittest.TestCase):
    def test_salted_hash_storage_and_reuse_prevention(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_history.db"
            store = PasswordHistoryStore(db_path)

            secret_pw = "Tr0ub4dor&3-Cobalt-91!"
            reused, _ = store.is_reused(secret_pw, username="alice")
            self.assertFalse(reused)

            entry = store.save_password(secret_pw, username="alice")
            self.assertEqual(entry.username, "alice")

            # Verify plaintext is not stored anywhere in SQLite file
            raw_db_bytes = db_path.read_bytes()
            self.assertNotIn(secret_pw.encode("utf-8"), raw_db_bytes)

            # Reuse check succeeds for alice, does not leak to bob
            reused_alice, used_at = store.is_reused(secret_pw, username="alice")
            self.assertTrue(reused_alice)
            self.assertIsNotNone(used_at)

            reused_bob, _ = store.is_reused(secret_pw, username="bob")
            self.assertFalse(reused_bob)

            # Saving the same password again for alice is blocked
            with self.assertRaises(ValueError):
                store.save_password(secret_pw, username="alice")

            # Listing & clearing
            self.assertEqual(len(store.list_history("alice")), 1)
            deleted = store.clear_history("alice")
            self.assertEqual(deleted, 1)
            self.assertEqual(len(store.list_history("alice")), 0)


if __name__ == "__main__":
    unittest.main()
