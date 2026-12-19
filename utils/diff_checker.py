"""
utils/diff_checker.py

Compares two saved JSON scan reports to track security posture changes over
time (score delta, open ports, security headers, subdomains, and paths).
"""

import json
import os


def _load_json_file(path: str) -> dict:
    """Safely load and validate a JSON scan report file."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Scan report file not found: {path}")

    try:
        with open(path, "r", encoding="utf-8") as file:
            data = json.load(file)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in '{path}': {exc}")

    if not isinstance(data, dict):
        raise ValueError(f"Expected a JSON object in '{path}'.")

    return data


def _extract_ports(scan: dict) -> set[int]:
    """Extract open port numbers from a scan report dictionary."""
    open_ports = scan.get("port_scan", {}).get("open_ports", [])
    return {item["port"] for item in open_ports if isinstance(item, dict) and "port" in item}


def _extract_headers(scan: dict) -> dict[str, bool]:
    """Extract security header presence map {header_name: is_present}."""
    headers = scan.get("http_audit", {}).get("security_headers", {})
    return {
        name: bool(info.get("present", False))
        for name, info in headers.items()
        if isinstance(info, dict)
    }


def _extract_subdomains(scan: dict) -> set[str]:
    """Extract discovered subdomain names from a scan report."""
    subs = scan.get("subdomains", {}).get("subdomains", [])
    return {str(sub) for sub in subs}


def _extract_directories(scan: dict) -> set[str]:
    """Extract discovered directory/file paths from a scan report."""
    findings = scan.get("dir_enum", {}).get("findings", [])
    return {item["path"] for item in findings if isinstance(item, dict) and "path" in item}


def compare_scans(old_json_path: str, new_json_path: str) -> dict:
    """
    Compare two JSON scan reports and return a structured diff dictionary.

    Raises:
        FileNotFoundError: If either JSON file does not exist.
        ValueError: If either file contains invalid JSON.
    """
    old_scan = _load_json_file(old_json_path)
    new_scan = _load_json_file(new_json_path)

    old_target = old_scan.get("target", {}).get("url") or old_scan.get("target", {}).get("hostname", "N/A")
    new_target = new_scan.get("target", {}).get("url") or new_scan.get("target", {}).get("hostname", "N/A")

    old_score = old_scan.get("score_summary", {}).get("score")
    new_score = new_scan.get("score_summary", {}).get("score")
    if isinstance(old_score, (int, float)) and isinstance(new_score, (int, float)):
        score_delta = new_score - old_score
    else:
        score_delta = None

    # 1. Open port changes
    old_ports = _extract_ports(old_scan)
    new_ports = _extract_ports(new_scan)

    # 2. HTTP security header fixes and regressions
    old_headers = _extract_headers(old_scan)
    new_headers = _extract_headers(new_scan)
    all_headers = sorted(set(old_headers.keys()) | set(new_headers.keys()))

    fixed_headers = [
        h for h in all_headers if not old_headers.get(h, False) and new_headers.get(h, False)
    ]
    regressed_headers = [
        h for h in all_headers if old_headers.get(h, False) and not new_headers.get(h, False)
    ]

    # 3. Subdomain changes
    old_subs = _extract_subdomains(old_scan)
    new_subs = _extract_subdomains(new_scan)

    # 4. Directory / path changes
    old_dirs = _extract_directories(old_scan)
    new_dirs = _extract_directories(new_scan)

    return {
        "old_target": old_target,
        "new_target": new_target,
        "old_score": old_score,
        "new_score": new_score,
        "score_delta": score_delta,
        "ports": {
            "added": sorted(new_ports - old_ports),
            "removed": sorted(old_ports - new_ports),
        },
        "headers": {
            "fixed": fixed_headers,
            "regressed": regressed_headers,
        },
        "subdomains": {
            "added": sorted(new_subs - old_subs),
            "removed": sorted(old_subs - new_subs),
        },
        "directories": {
            "added": sorted(new_dirs - old_dirs),
            "removed": sorted(old_dirs - new_dirs),
        },
    }
