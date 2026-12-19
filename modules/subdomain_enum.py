"""
modules/subdomain_enum.py

Performs passive subdomain discovery by querying Certificate Transparency (CT)
logs via crt.sh. Passive reconnaissance does not send any traffic directly
to the target server.
"""

import re
import requests

# Maximum number of subdomains returned in the list to keep terminal output readable
MAX_SUBDOMAINS = 50

# Custom User-Agent header so crt.sh identifies the educational project politely
HEADERS = {
    "User-Agent": "WebReconAuditTool/1.0 (Educational Cybersecurity Project)"
}

# Basic regex to ensure each cleaned entry is a valid hostname
HOSTNAME_REGEX = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
)


def _is_valid_subdomain(candidate: str, target_domain: str) -> bool:
    """
    Return True if candidate is a valid hostname that matches or belongs to
    target_domain (e.g., 'www.example.com' for 'example.com').
    """
    if not candidate or len(candidate) > 253:
        return False
    if not HOSTNAME_REGEX.match(candidate):
        return False
    return candidate == target_domain or candidate.endswith(f".{target_domain}")


def run_subdomain_enum(target_info: dict, mode: str = "full", timeout: int = 8) -> dict:
    """
    Discover subdomains passively using Certificate Transparency logs (crt.sh).

    Args:
        target_info (dict): Parsed target dictionary from utils.validator.
        mode (str): 'quick' (skipped for speed) or 'full'.
        timeout (int): Request timeout in seconds (default: 8).

    Returns:
        dict containing status, total_found, subdomains (capped at 50),
        and truncated (bool) when completed, or reason/error otherwise.
    """
    hostname = target_info["hostname"].lower()

    # Skip for localhost or private IP targets
    if target_info.get("is_local", False):
        return {
            "status": "skipped",
            "reason": "Local or private network target",
            "total_found": 0,
            "subdomains": [],
        }

    # Skip in quick mode to keep scans fast
    if mode == "quick":
        return {
            "status": "skipped",
            "reason": "Skipped in quick mode for speed",
            "total_found": 0,
            "subdomains": [],
        }

    url = f"https://crt.sh/?q=%25.{hostname}&output=json"

    try:
        response = requests.get(url, headers=HEADERS, timeout=timeout)

        # Handle common crt.sh rate-limit / temporary server errors gracefully
        if response.status_code in (429, 502, 503):
            return {
                "status": "error",
                "error": f"crt.sh is temporarily unavailable or rate-limiting (HTTP {response.status_code}).",
                "total_found": 0,
                "subdomains": [],
            }

        if response.status_code != 200:
            return {
                "status": "error",
                "error": f"crt.sh returned unexpected HTTP status {response.status_code}.",
                "total_found": 0,
                "subdomains": [],
            }

        # Parse JSON response safely
        try:
            data = response.json()
        except ValueError:
            return {
                "status": "error",
                "error": "crt.sh returned a non-JSON response.",
                "total_found": 0,
                "subdomains": [],
            }

        if not isinstance(data, list):
            return {
                "status": "error",
                "error": "Unexpected data format received from crt.sh.",
                "total_found": 0,
                "subdomains": [],
            }

        # Clean, deduplicate, and filter discovered hostnames
        discovered: set[str] = set()
        for entry in data:
            name_value = entry.get("name_value", "")
            if not isinstance(name_value, str):
                continue

            for line in name_value.splitlines():
                cleaned = line.strip().lower()
                # Remove wildcard prefix (e.g., '*.example.com' -> 'example.com')
                if cleaned.startswith("*."):
                    cleaned = cleaned[2:]

                if _is_valid_subdomain(cleaned, hostname):
                    discovered.add(cleaned)

        sorted_subdomains = sorted(discovered)
        total_found = len(sorted_subdomains)
        truncated = total_found > MAX_SUBDOMAINS

        return {
            "status": "completed",
            "source": "crt.sh",
            "total_found": total_found,
            "truncated": truncated,
            "subdomains": sorted_subdomains[:MAX_SUBDOMAINS],
        }

    except requests.exceptions.Timeout:
        return {
            "status": "error",
            "error": f"crt.sh request timed out after {timeout}s.",
            "total_found": 0,
            "subdomains": [],
        }
    except requests.exceptions.RequestException as exc:
        return {
            "status": "error",
            "error": f"Failed to query crt.sh: {exc}",
            "total_found": 0,
            "subdomains": [],
        }
