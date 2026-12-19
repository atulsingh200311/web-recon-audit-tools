"""
tests/test_scope_and_ratelimit.py

Offline unit tests for utils/scope.py:
    - load_entries_from_file()
    - is_excluded() (exact, wildcard, non-matching)
    - RateLimiter spacing enforcement
"""

import os
import tempfile
import time
import unittest

from utils.scope import RateLimiter, is_excluded, load_entries_from_file


class TestScopeAndRateLimit(unittest.TestCase):
    """Unit tests for scope loading, exclusion matching, and rate limiting."""

    def test_load_entries_from_file_cleans_and_deduplicates(self):
        content = (
            "# Sample target list\n"
            "\n"
            "  https://example.com  \n"
            "# Another comment\n"
            "http://127.0.0.1:8000\n"
            "https://example.com\n"
            "   \n"
            "admin.example.com\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "targets.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)

            entries = load_entries_from_file(path)

        self.assertEqual(
            entries,
            ["https://example.com", "http://127.0.0.1:8000", "admin.example.com"],
        )

    def test_is_excluded_exact_wildcard_and_non_match(self):
        exclusions = ["admin.corp.test", "10.0.0.5", "*.internal.example.com"]

        # Exact matches (case-insensitive)
        self.assertTrue(is_excluded("ADMIN.corp.test", exclusions))
        self.assertTrue(is_excluded("10.0.0.5", exclusions))

        # Wildcard matches (subdomain and base domain)
        self.assertTrue(is_excluded("dev.internal.example.com", exclusions))
        self.assertTrue(is_excluded("internal.example.com", exclusions))

        # Non-matches
        self.assertFalse(is_excluded("example.com", exclusions))
        self.assertFalse(is_excluded("notinternal.example.com", exclusions))
        self.assertFalse(is_excluded("127.0.0.1", exclusions))

    def test_rate_limiter_enforces_minimum_spacing(self):
        limiter = RateLimiter(requests_per_second=20.0)  # 0.05s between calls
        start = time.monotonic()
        limiter.wait()
        limiter.wait()
        limiter.wait()
        elapsed = time.monotonic() - start

        # 3 calls at 20 RPS need at least ~0.10s (allow small scheduling margin)
        self.assertGreaterEqual(elapsed, 0.09)


if __name__ == "__main__":
    unittest.main()
