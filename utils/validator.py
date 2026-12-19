"""
utils/validator.py

Validates and parses user-supplied target URLs or domain names.
Uses only Python standard library modules so it is clean, portable,
and easy to explain in a college viva.
"""

import ipaddress
import re
from urllib.parse import urlparse

# Regex for a valid domain name (e.g., example.com, sub.domain.org)
# - Labels are 1-63 characters, letters/digits/hyphens, cannot start/end with '-'
# - Final TLD must be at least 2 alphabetic characters
DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


def _is_local_target(hostname: str) -> bool:
    """
    Return True if the hostname refers to localhost, loopback, or a private IP.

    Private IPv4 ranges covered by ipaddress.is_private include:
        - 10.0.0.0/8
        - 172.16.0.0/12 (172.16.x.x - 172.31.x.x)
        - 192.168.0.0/16
    Loopback includes:
        - 127.0.0.1 (and 127.0.0.0/8)
        - ::1 (IPv6 loopback)
    """
    if hostname == "localhost":
        return True

    try:
        ip_obj = ipaddress.ip_address(hostname)
        return ip_obj.is_loopback or ip_obj.is_private
    except ValueError:
        # Hostname is a domain name, not an IP address
        return False


def _is_valid_hostname(hostname: str) -> bool:
    """Return True if hostname is 'localhost', a valid IP, or a valid domain."""
    if not hostname or len(hostname) > 253:
        return False

    if hostname == "localhost":
        return True

    # Check if it is a valid IPv4 or IPv6 address
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    # Otherwise, validate it as a domain name
    return bool(DOMAIN_REGEX.match(hostname))


def validate_and_parse_target(target: str) -> dict:
    """
    Validate and parse a target URL, domain name, or IP address.

    Rules:
        - Rejects empty strings, whitespace inside the target, or invalid hostnames.
        - If http:// or https:// is missing, defaults to http://.
        - Determines port (80 for http, 443 for https if not explicitly provided).
        - Detects whether the target is local/private (is_local).

    Returns:
        dict with keys:
            original (str): Exact input string given by the user.
            url (str): Normalized base URL (scheme://hostname or with :port).
            scheme (str): 'http' or 'https'.
            hostname (str): Lowercase hostname or IP address.
            port (int): Target port number.
            is_local (bool): True if localhost, loopback, or private IP.

    Raises:
        ValueError: If the target is invalid.
    """
    if not isinstance(target, str):
        raise ValueError("Target must be a string.")

    original = target
    cleaned = target.strip()

    # Reject empty strings
    if not cleaned:
        raise ValueError("Target cannot be empty.")

    # Reject spaces anywhere inside the target string
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid target '{original}': target cannot contain spaces.")

    # Add default scheme (http://) if no scheme is provided
    if "://" not in cleaned:
        candidate_url = f"http://{cleaned}"
    else:
        candidate_url = cleaned

    parsed = urlparse(candidate_url)

    # Allow only http and https schemes
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(
            f"Unsupported scheme '{scheme}'. Only 'http' and 'https' are allowed."
        )

    # Extract hostname (automatically lowercased by urlparse)
    hostname = (parsed.hostname or "").rstrip(".")
    if not _is_valid_hostname(hostname):
        raise ValueError(
            f"Invalid hostname in target '{original}'. "
            "Provide a valid domain (e.g., example.com), IP, or localhost."
        )

    # Safely parse the port (urlparse.port raises ValueError on invalid ports)
    try:
        port = parsed.port
    except ValueError:
        raise ValueError(f"Invalid port specified in target '{original}'.")

    # Apply default port if none was given
    if port is None:
        port = 443 if scheme == "https" else 80
    elif not (1 <= port <= 65535):
        raise ValueError(f"Port '{port}' is out of valid range (1-65535).")

    # Build a clean normalized URL (wrap IPv6 addresses in brackets)
    host_for_url = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        normalized_url = f"{scheme}://{host_for_url}"
    else:
        normalized_url = f"{scheme}://{host_for_url}:{port}"

    return {
        "original": original,
        "url": normalized_url,
        "scheme": scheme,
        "hostname": hostname,
        "port": port,
        "is_local": _is_local_target(hostname),
    }
