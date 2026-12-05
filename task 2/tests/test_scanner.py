"""Unit and integration tests for Task 2 Vulnerability Scanner."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

TASK_DIR = Path(__file__).resolve().parents[1]
if str(TASK_DIR) not in sys.path:
    sys.path.insert(0, str(TASK_DIR))

from demo_target import DemoTargetCluster
from reporter import save_reports, to_html, to_json, to_markdown
from scanner import detect_outdated_software, parse_ports, run_scan
from versions_db import is_version_outdated


class TestVersionChecks(unittest.TestCase):
    def test_version_comparison(self) -> None:
        self.assertTrue(is_version_outdated("2.4.49", (2, 4, 59)))
        self.assertFalse(is_version_outdated("2.4.60", (2, 4, 59)))
        self.assertTrue(is_version_outdated("7.4.3", (8, 3, 0)))

    def test_detect_outdated_software_from_banners(self) -> None:
        sources = [
            ("HTTP Server", "Apache/2.4.49 (Unix)"),
            ("SSH Banner", "SSH-2.0-OpenSSH_7.4p1"),
            ("Clean nginx", "nginx/1.26.2"),
        ]
        detected, findings = detect_outdated_software(sources)
        self.assertEqual(len(detected), 3)
        products_flagged = {f.title for f in findings}
        self.assertTrue(any("Apache HTTP Server" in t for t in products_flagged))
        self.assertTrue(any("OpenSSH" in t for t in products_flagged))
        self.assertFalse(any("nginx" in t for t in products_flagged))

    def test_parse_ports(self) -> None:
        self.assertEqual(parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            parse_ports("99999")


class TestDemoScanAndReports(unittest.TestCase):
    def test_full_scan_against_demo_target(self) -> None:
        with DemoTargetCluster() as demo:
            report = run_scan(host="127.0.0.1", ports=demo.ports, url=demo.http_url, timeout=0.8)

        self.assertEqual(len(report.open_ports), 3)
        self.assertGreaterEqual(report.risk_score, 70)
        self.assertEqual(report.risk_grade, "F")

        titles = " | ".join(f.title for f in report.findings)
        self.assertIn("Apache HTTP Server", titles)
        self.assertIn("OpenSSH", titles)
        self.assertIn("vsftpd", titles)
        self.assertIn("PHP", titles)
        self.assertIn("jQuery", titles)
        self.assertIn("/.env", titles)
        self.assertIn("/.git/HEAD", titles)
        self.assertIn("CORS", titles)
        self.assertIn("PHPSESSID", titles)

        # Verify report generation in all formats
        md = to_markdown(report)
        self.assertIn("# Vulnerability Assessment Report", md)
        self.assertIn("CVE-2021-41773", md)

        parsed_json = json.loads(to_json(report))
        self.assertEqual(parsed_json["target_host"], "127.0.0.1")

        html_doc = to_html(report)
        self.assertIn("<!DOCTYPE html>", html_doc)
        self.assertIn("Apache HTTP Server", html_doc)

        with tempfile.TemporaryDirectory() as tmpdir:
            written = save_reports(report, Path(tmpdir) / "proof_report", fmt="all")
            self.assertEqual(len(written), 3)
            for p in written:
                self.assertTrue(p.exists())
                self.assertGreater(p.stat().st_size, 100)


if __name__ == "__main__":
    unittest.main()
