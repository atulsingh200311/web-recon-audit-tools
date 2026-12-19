"""
utils/scope.py

Provides scope management helpers and a thread-safe HTTP rate limiter:
    - load_entries_from_file(): load deduplicated targets/exclusions from a file
    - is_excluded(): match hostnames against exact or wildcard exclusion rules
    - RateLimiter: cap outgoing HTTP requests per second safely across threads
"""

import os
import threading
import time


def load_entries_from_file(file_path: str) -> list[str]:
    """
    Read non-empty, non-comment lines from a text file, strip whitespace,
    and deduplicate while preserving original order.

    Raises:
        FileNotFoundError: If file_path does not exist.
    """
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"Scope file not found: {file_path}")

    entries: list[str] = []
    seen: set[str] = set()

    with open(file_path, "r", encoding="utf-8") as file:
        for raw_line in file:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line not in seen:
                entries.append(line)
                seen.add(line)

    return entries


def is_excluded(hostname: str, exclusions: list[str]) -> bool:
    """
    Return True if hostname matches any exclusion rule (case-insensitive).

    Supported rules:
        - Exact match: 'admin.example.com' or '10.0.0.5'
        - Wildcard subdomain match: '*.internal.example.com' matches both
          'dev.internal.example.com' and 'internal.example.com'
    """
    if not hostname or not exclusions:
        return False

    host_lower = hostname.strip().lower().rstrip(".")

    for raw_rule in exclusions:
        rule = raw_rule.strip().lower().rstrip(".")
        if not rule:
            continue

        if rule.startswith("*."):
            base_domain = rule[2:]
            if host_lower == base_domain or host_lower.endswith(f".{base_domain}"):
                return True
        elif host_lower == rule:
            return True

    return False


class RateLimiter:
    """
    Thread-safe rate limiter that enforces a minimum time interval between
    consecutive outgoing HTTP requests.
    """

    def __init__(self, requests_per_second: float = 5.0) -> None:
        # Enforce a sensible minimum rate of 0.5 RPS
        self.requests_per_second = max(0.5, float(requests_per_second))
        self.min_interval = 1.0 / self.requests_per_second
        self._lock = threading.Lock()
        self._last_request_time: float | None = None

    def wait(self) -> None:
        """
        Block briefly if needed so requests do not exceed requests_per_second.
        Safe to call from multiple ThreadPoolExecutor worker threads.
        """
        with self._lock:
            now = time.monotonic()
            if self._last_request_time is not None:
                elapsed = now - self._last_request_time
                remaining = self.min_interval - elapsed
                if remaining > 0:
                    time.sleep(remaining)
                    now = time.monotonic()
            self._last_request_time = now
