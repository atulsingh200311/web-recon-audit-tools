"""
modules/dir_enum.py

Lightweight, beginner-friendly directory and common path checker.
Reads paths from `wordlists/common_dirs.txt`, checks robots.txt/sitemap.xml,
performs a soft-404 baseline check to reduce false positives, and scans
concurrently with ThreadPoolExecutor.
"""

import concurrent.futures
import os
import time

import requests

# Status codes recorded as notable findings
INTERESTING_STATUS_CODES = {200, 204, 301, 302, 401, 403}

# Custom User-Agent header identifying this educational audit tool
DEFAULT_HEADERS = {
    "User-Agent": "WebReconAuditTool/1.0 (Educational Cybersecurity Project)"
}

# Random non-existent path used to detect catch-all ("soft 404") responses
SOFT_404_PROBE_PATH = "nonexistent-recon-check-9x8z7"


def _load_wordlist(wordlist_path: str, mode: str) -> list[str]:
    """
    Load non-empty paths from the wordlist file.
    In 'quick' mode, return only the first 15 entries; in 'full' mode, return all.
    """
    if not os.path.isfile(wordlist_path):
        raise FileNotFoundError(f"Wordlist file not found: {wordlist_path}")

    with open(wordlist_path, "r", encoding="utf-8") as file:
        paths = [
            line.strip().lstrip("/")
            for line in file
            if line.strip() and not line.strip().startswith("#")
        ]

    return paths[:15] if mode == "quick" else paths


def _check_robots_and_sitemap(
    session: requests.Session,
    base_url: str,
    timeout: float,
    rate_limiter=None,
) -> tuple[list[str], list[dict]]:
    """
    Check /robots.txt and /sitemap.xml.
    If /robots.txt returns HTTP 200, extract any 'Disallow:' entries.
    """
    disallow_entries: list[str] = []
    meta_findings: list[dict] = []

    for special_path in ("robots.txt", "sitemap.xml"):
        url = f"{base_url}/{special_path}"
        try:
            if rate_limiter is not None:
                rate_limiter.wait()
            resp = session.get(url, headers=DEFAULT_HEADERS, timeout=timeout, allow_redirects=False)
            content_length = len(resp.content)

            if resp.status_code in INTERESTING_STATUS_CODES:
                meta_findings.append(
                    {
                        "path": f"/{special_path}",
                        "url": url,
                        "status_code": resp.status_code,
                        "content_length": content_length,
                    }
                )

            if special_path == "robots.txt" and resp.status_code == 200:
                for line in resp.text.splitlines():
                    stripped = line.strip()
                    if stripped.lower().startswith("disallow:"):
                        value = stripped.split(":", 1)[1].strip()
                        if value:
                            disallow_entries.append(value)
        except requests.exceptions.RequestException:
            continue

    return disallow_entries, meta_findings


def _check_soft_404(
    session: requests.Session,
    base_url: str,
    timeout: float,
    rate_limiter=None,
) -> tuple[bool, int | None]:
    """
    Request a random non-existent path. If the server responds with HTTP 200,
    record its content length so identical-length catch-all pages are ignored.
    """
    probe_url = f"{base_url}/{SOFT_404_PROBE_PATH}"
    try:
        if rate_limiter is not None:
            rate_limiter.wait()
        resp = session.get(
            probe_url,
            headers=DEFAULT_HEADERS,
            timeout=timeout,
            allow_redirects=False,
        )
        if resp.status_code == 200:
            return True, len(resp.content)
    except requests.exceptions.RequestException:
        pass

    return False, None


def _check_single_path(
    base_url: str,
    path: str,
    timeout: float,
    soft_404_detected: bool,
    soft_404_length: int | None,
    is_local: bool = False,
    rate_limiter=None,
) -> dict | None:
    """
    Send a GET request for a single path and return a finding dictionary
    if the status code is interesting and not a soft-404.
    """
    url = f"{base_url}/{path}"
    try:
        with requests.Session() as session:
            if is_local:
                session.trust_env = False
            if rate_limiter is not None:
                rate_limiter.wait()
            resp = session.get(
                url,
                headers=DEFAULT_HEADERS,
                timeout=timeout,
                allow_redirects=False,
            )
        status_code = resp.status_code
        content_length = len(resp.content)

        # Skip catch-all 200 responses matching the soft-404 baseline length
        if soft_404_detected and status_code == 200 and content_length == soft_404_length:
            return None

        if status_code in INTERESTING_STATUS_CODES:
            return {
                "path": f"/{path}",
                "url": url,
                "status_code": status_code,
                "content_length": content_length,
            }
    except requests.exceptions.RequestException:
        return None

    return None


def run_dir_enum(
    target_info: dict,
    mode: str = "quick",
    wordlist_path: str = "wordlists/common_dirs.txt",
    timeout: float = 3.0,
    max_workers: int = 10,
    rate_limiter=None,
) -> dict:
    """
    Enumerate common web paths and inspect robots.txt / sitemap.xml.

    Args:
        target_info (dict): Output dict from utils.validator.validate_and_parse_target().
        mode (str): 'quick' (first 15 wordlist entries) or 'full' (all entries).
        wordlist_path (str): Path to the directory wordlist file.
        timeout (float): Per-request timeout in seconds (default: 3.0).
        max_workers (int): Concurrent worker threads (default: 10).

    Returns:
        dict with status, checked_count, duration_seconds, soft_404_detected,
        robots_disallow, and sorted findings.
    """
    base_url = target_info["url"].rstrip("/")
    is_local = target_info.get("is_local", False)
    start_time = time.perf_counter()

    try:
        wordlist_paths = _load_wordlist(wordlist_path, mode=mode)
    except FileNotFoundError as exc:
        return {
            "status": "error",
            "error": str(exc),
            "checked_count": 0,
            "duration_seconds": round(time.perf_counter() - start_time, 2),
            "soft_404_detected": False,
            "robots_disallow": [],
            "findings": [],
        }

    # Use a Session for the initial baseline and robots/sitemap checks
    with requests.Session() as session:
        if is_local:
            session.trust_env = False
        robots_disallow, meta_findings = _check_robots_and_sitemap(
            session, base_url, timeout, rate_limiter=rate_limiter
        )
        soft_404_detected, soft_404_length = _check_soft_404(
            session, base_url, timeout, rate_limiter=rate_limiter
        )

    findings: list[dict] = list(meta_findings)
    seen_paths = {item["path"] for item in findings}

    # Remove duplicates that were already checked (e.g., robots.txt, sitemap.xml)
    paths_to_check = [p for p in wordlist_paths if f"/{p}" not in seen_paths]

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [
            executor.submit(
                _check_single_path,
                base_url,
                path,
                timeout,
                soft_404_detected,
                soft_404_length,
                is_local,
                rate_limiter,
            )
            for path in paths_to_check
        ]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result is not None and result["path"] not in seen_paths:
                findings.append(result)
                seen_paths.add(result["path"])

    # Sort by HTTP status code first, then alphabetically by path
    findings.sort(key=lambda item: (item["status_code"], item["path"]))
    duration = round(time.perf_counter() - start_time, 2)

    return {
        "status": "completed",
        "checked_count": len(paths_to_check) + 2,  # includes robots.txt and sitemap.xml
        "duration_seconds": duration,
        "soft_404_detected": soft_404_detected,
        "robots_disallow": robots_disallow,
        "findings": findings,
    }
