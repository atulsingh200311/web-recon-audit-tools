"""
tests/test_markdown_and_history.py

Offline unit tests for:
    - Markdown report export (utils/report_gen.py -> save_markdown_report)
    - SQLite scan history manager (utils/history_db.py)
"""

import os
import tempfile
import unittest

from utils.history_db import get_previous_scan, get_recent_scans, record_scan
from utils.report_gen import save_markdown_report


class TestMarkdownAndHistory(unittest.TestCase):
    """Unit tests for Markdown export and SQLite history persistence."""

    def test_save_markdown_report_normal_scan(self):
        scan_results = {
            "timestamp": "2026-12-19T12:00:00+00:00",
            "target": {"url": "https://example.test", "hostname": "example.test"},
            "mode": "quick",
            "score_summary": {
                "score": 82,
                "grade": "B",
                "risk_level": "Low",
                "incomplete": False,
                "total_issues": 1,
                "deductions": [
                    {
                        "category": "HTTP Headers",
                        "issue": "Missing header: X-Frame-Options",
                        "severity": "Medium",
                        "penalty": 7,
                        "remediation": "Set X-Frame-Options to DENY.",
                    }
                ],
            },
            "port_scan": {"status": "completed", "open_ports": []},
            "http_audit": {"status": "completed", "security_headers": {}},
            "http_deep_audit": {"status": "completed", "waf_cdn": ["Cloudflare"]},
            "ssl_check": {"status": "skipped", "reason": "Test"},
            "subdomains": {"status": "skipped", "reason": "Quick mode"},
            "dir_enum": {"status": "skipped", "reason": "Test"},
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            md_path = save_markdown_report(scan_results, tmpdir)
            self.assertTrue(os.path.isfile(md_path))
            self.assertTrue(md_path.endswith(".md"))

            with open(md_path, "r", encoding="utf-8") as f:
                content = f.read()

        self.assertIn("# Automated Web Recon & Security Audit Report", content)
        self.assertIn("## Executive Summary", content)
        self.assertIn("82/100", content)
        self.assertIn("Missing header: X-Frame-Options", content)
        self.assertIn("Set X-Frame-Options to DENY.", content)

    def test_save_markdown_report_incomplete_scan(self):
        scan_results = {
            "timestamp": "2026-12-19T12:05:00+00:00",
            "target": {"url": "http://127.0.0.1:59999", "hostname": "127.0.0.1"},
            "mode": "quick",
            "score_summary": {
                "score": None,
                "grade": "Incomplete",
                "risk_level": "Unknown",
                "incomplete": True,
                "incomplete_reason": "Primary HTTP header audit failed; score cannot be certified.",
                "total_issues": 0,
                "deductions": [],
            },
            "port_scan": {"status": "completed", "open_ports": []},
            "http_audit": {"status": "error", "error": "Connection refused"},
            "http_deep_audit": {"status": "error", "error": "Connection refused"},
            "ssl_check": {"status": "skipped", "reason": "Local HTTP target"},
            "subdomains": {"status": "skipped", "reason": "Local target"},
            "dir_enum": {"status": "skipped", "reason": "Unreachable"},
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            md_path = save_markdown_report(scan_results, tmpdir)
            with open(md_path, "r", encoding="utf-8") as f:
                content = f.read()

        self.assertIn("N/A (Incomplete)", content)
        self.assertIn("Incomplete Audit", content)

    def test_history_db_record_recent_and_previous(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "history.db")

            scan1 = {
                "timestamp": "2026-12-19T10:00:00+00:00",
                "target": {"url": "https://example.test", "hostname": "example.test"},
                "mode": "quick",
                "score_summary": {
                    "score": 60,
                    "grade": "D",
                    "risk_level": "High",
                    "incomplete": False,
                    "total_issues": 4,
                },
                "port_scan": {"open_ports": [{"port": 80}, {"port": 443}]},
            }
            scan2 = {
                "timestamp": "2026-12-19T11:00:00+00:00",
                "target": {"url": "https://example.test", "hostname": "example.test"},
                "mode": "full",
                "score_summary": {
                    "score": 78,
                    "grade": "C",
                    "risk_level": "Moderate",
                    "incomplete": False,
                    "total_issues": 2,
                },
                "port_scan": {"open_ports": [{"port": 443}]},
            }

            id1 = record_scan(scan1, {"json_path": "a.json", "html_path": "a.html", "md_path": "a.md"}, db_path)
            id2 = record_scan(scan2, {"json_path": "b.json", "html_path": "b.html", "md_path": "b.md"}, db_path)
            self.assertGreater(id2, id1)

            recent = get_recent_scans(limit=10, db_path=db_path)
            self.assertEqual(len(recent), 2)
            self.assertEqual(recent[0]["score"], 78)  # newest first
            self.assertEqual(recent[1]["score"], 60)

            prev = get_previous_scan("example.test", db_path=db_path)
            self.assertIsNotNone(prev)
            self.assertEqual(prev["score"], 78)
            self.assertEqual(prev["md_path"], "b.md")

            self.assertIsNone(get_previous_scan("unknown.test", db_path=db_path))


if __name__ == "__main__":
    unittest.main()
