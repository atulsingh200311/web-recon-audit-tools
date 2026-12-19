"""
tests/test_deep_audit_and_scoring.py

Offline unit tests (no live internet calls) for:
    - Weak CSP directive parser
    - CORS reflection check
    - Non-destructive HTTP OPTIONS methods audit
    - Passive WAF / CDN fingerprinting
    - Security scoring & grading engine (utils/scoring.py)
    - Scan diff checker (utils/diff_checker.py)
"""

import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock

from modules.http_deep_audit import (
    TEST_ORIGIN,
    _check_cors,
    _check_http_methods,
    _detect_waf_cdn,
    _parse_weak_csp,
)
from utils.diff_checker import compare_scans
from utils.scoring import calculate_security_score


def _make_mock_response(headers: dict, status_code: int = 200) -> MagicMock:
    """Helper to create a lightweight mocked requests.Response object."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers
    return resp


class TestDeepHttpAudit(unittest.TestCase):
    """Unit tests for modules/http_deep_audit.py helper functions."""

    def test_weak_csp_flags_all_risky_patterns(self):
        headers = {
            "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'"
        }
        result = _parse_weak_csp(headers)

        self.assertTrue(result["present"])
        issues = [item["issue"] for item in result["findings"]]

        self.assertTrue(any("'unsafe-inline'" in issue for issue in issues))
        self.assertTrue(any("'unsafe-eval'" in issue for issue in issues))
        self.assertTrue(any("wildcard '*'" in issue for issue in issues))
        self.assertTrue(any("object-src 'none'" in issue for issue in issues))
        self.assertEqual(len(result["findings"]), 4)

    def test_strong_csp_has_zero_issues(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'"
        }
        result = _parse_weak_csp(headers)

        self.assertTrue(result["present"])
        self.assertEqual(result["findings"], [])

    def test_cors_reflection_with_credentials_is_high(self):
        session = MagicMock()
        session.get.return_value = _make_mock_response(
            {
                "Access-Control-Allow-Origin": TEST_ORIGIN,
                "Access-Control-Allow-Credentials": "true",
            }
        )

        result = _check_cors(session, "https://target.test", timeout=5)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["severity"], "High")
        self.assertTrue(result["acac"])
        self.assertEqual(result["acao"], TEST_ORIGIN)

    def test_cors_safe_response_is_ok(self):
        session = MagicMock()
        session.get.return_value = _make_mock_response({})

        result = _check_cors(session, "https://target.test", timeout=5)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["severity"], "OK")
        self.assertFalse(result["acac"])
        self.assertIsNone(result["acao"])

    def test_options_flags_risky_advertised_methods(self):
        session = MagicMock()
        session.options.return_value = _make_mock_response(
            {"Allow": "GET, POST, PUT, DELETE, TRACE"}
        )

        result = _check_http_methods(session, "https://target.test", timeout=5)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["risky_methods"], ["DELETE", "PUT", "TRACE"])

    def test_options_safe_methods_are_ok(self):
        session = MagicMock()
        session.options.return_value = _make_mock_response(
            {"Allow": "GET, HEAD, OPTIONS"}
        )

        result = _check_http_methods(session, "https://target.test", timeout=5)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["risky_methods"], [])
        self.assertEqual(result["allowed_methods"], ["GET", "HEAD", "OPTIONS"])

    def test_passive_waf_cdn_detects_cloudflare(self):
        headers = {
            "cf-ray": "12345-BOM",
            "server": "cloudflare",
        }
        detected = _detect_waf_cdn(headers)
        self.assertIn("Cloudflare", detected)


class TestScoringAndDiff(unittest.TestCase):
    """Unit tests for utils/scoring.py and utils/diff_checker.py."""

    def test_scoring_engine_deep_audit_deductions(self):
        synthetic_scan = {
            "target": {"url": "https://demo.test", "scheme": "https", "is_local": False},
            "ssl_check": {"status": "completed", "has_ssl": True, "is_expired": False, "expiring_soon": False},
            "port_scan": {"open_ports": []},
            "http_audit": {"status": "completed", "security_headers": {}, "tech_stack": {}, "cookies": []},
            "dir_enum": {"findings": []},
            "http_deep_audit": {
                "status": "completed",
                "redirect_hsts": {
                    "redirect_checked": True,
                    "redirects_to_https": False,
                    "hsts_present": False,
                    "hsts_weak_max_age": False,
                },
                "csp": {
                    "present": True,
                    "findings": [
                        {
                            "severity": "Medium",
                            "issue": "CSP allows 'unsafe-inline'",
                            "remediation": "Replace 'unsafe-inline' with nonces or hashes.",
                        }
                    ],
                },
                "cors": {
                    "severity": "High",
                    "issue": "Server reflects untrusted Origin with credentials",
                    "remediation": "Validate Origin against an allowlist.",
                },
                "methods": {
                    "risky_methods": ["PUT", "DELETE"],
                    "remediation": "Disable unnecessary advertised methods.",
                },
            },
        }

        result = calculate_security_score(synthetic_scan)

        # 100 - 10 (no HTTPS redirect) - 6 (weak CSP) - 15 (high CORS) - 6 (risky methods) = 63
        self.assertEqual(result["score"], 63)
        self.assertEqual(result["grade"], "D")
        self.assertEqual(result["risk_level"], "High")
        self.assertEqual(result["total_issues"], 4)

        penalties = sorted(item["penalty"] for item in result["deductions"])
        self.assertEqual(penalties, [6, 6, 10, 15])

    def test_compare_scans_computes_accurate_diff(self):
        old_scan = {
            "target": {"url": "http://127.0.0.1:8000"},
            "score_summary": {"score": 58},
            "port_scan": {"open_ports": [{"port": 22}, {"port": 8000}]},
            "http_audit": {
                "security_headers": {
                    "X-Frame-Options": {"present": False},
                    "Content-Security-Policy": {"present": True},
                }
            },
            "subdomains": {"subdomains": ["old.test"]},
            "dir_enum": {"findings": [{"path": "/robots.txt"}]},
        }
        new_scan = {
            "target": {"url": "http://127.0.0.1:8000"},
            "score_summary": {"score": 73},
            "port_scan": {"open_ports": [{"port": 8000}, {"port": 8080}]},
            "http_audit": {
                "security_headers": {
                    "X-Frame-Options": {"present": True},
                    "Content-Security-Policy": {"present": False},
                }
            },
            "subdomains": {"subdomains": ["api.test"]},
            "dir_enum": {"findings": [{"path": "/robots.txt"}, {"path": "/admin"}]},
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            old_path = os.path.join(tmpdir, "old.json")
            new_path = os.path.join(tmpdir, "new.json")
            with open(old_path, "w", encoding="utf-8") as f:
                json.dump(old_scan, f)
            with open(new_path, "w", encoding="utf-8") as f:
                json.dump(new_scan, f)

            diff = compare_scans(old_path, new_path)

        self.assertEqual(diff["score_delta"], 15)
        self.assertEqual(diff["ports"]["added"], [8080])
        self.assertEqual(diff["ports"]["removed"], [22])
        self.assertEqual(diff["headers"]["fixed"], ["X-Frame-Options"])
        self.assertEqual(diff["headers"]["regressed"], ["Content-Security-Policy"])
        self.assertEqual(diff["subdomains"]["added"], ["api.test"])
        self.assertEqual(diff["subdomains"]["removed"], ["old.test"])
        self.assertEqual(diff["directories"]["added"], ["/admin"])
        self.assertEqual(diff["directories"]["removed"], [])

    def test_scoring_fail_closed_when_http_audit_errors(self):
        scan_results = {
            "target": {"url": "http://127.0.0.1:59999", "scheme": "http", "is_local": True},
            "ssl_check": {"status": "skipped", "has_ssl": False},
            "port_scan": {"open_ports": []},
            "http_headers": {"status": "error", "error": "RemoteDisconnected"},
            "http_deep_audit": {"status": "error", "error": "Connection refused"},
            "dir_enum": {"findings": []},
        }

        result = calculate_security_score(scan_results)
        self.assertTrue(result["incomplete"])
        self.assertIsNone(result["score"])
        self.assertEqual(result["grade"], "Incomplete")
        self.assertEqual(result["risk_level"], "Unknown")
        self.assertTrue(result["incomplete_reason"])

    def test_compare_scans_handles_incomplete_score(self):
        old_scan = {
            "target": {"url": "http://127.0.0.1:8000"},
            "score_summary": {"score": None, "grade": "Incomplete"},
            "port_scan": {"open_ports": []},
            "http_audit": {"security_headers": {}},
            "subdomains": {"subdomains": []},
            "dir_enum": {"findings": []},
        }
        new_scan = {
            "target": {"url": "http://127.0.0.1:8000"},
            "score_summary": {"score": 69, "grade": "C"},
            "port_scan": {"open_ports": [{"port": 8000}]},
            "http_audit": {"security_headers": {}},
            "subdomains": {"subdomains": []},
            "dir_enum": {"findings": []},
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            old_path = os.path.join(tmpdir, "old.json")
            new_path = os.path.join(tmpdir, "new.json")
            with open(old_path, "w", encoding="utf-8") as f:
                json.dump(old_scan, f)
            with open(new_path, "w", encoding="utf-8") as f:
                json.dump(new_scan, f)

            diff = compare_scans(old_path, new_path)

        self.assertIsNone(diff["old_score"])
        self.assertEqual(diff["new_score"], 69)
        self.assertIsNone(diff["score_delta"])
        self.assertEqual(diff["ports"]["added"], [8000])


if __name__ == "__main__":
    unittest.main()
