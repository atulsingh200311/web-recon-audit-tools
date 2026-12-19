"""
modules/ssl_check.py

Audits the SSL/TLS certificate of a target server using Python's built-in
`ssl` and `socket` libraries with a strict timeout.
"""

import socket
import ssl
from datetime import datetime, timezone


def _format_cert_name(name_tuple) -> str:
    """
    Convert an X.509 issuer/subject tuple from ssl.getpeercert() into a
    readable string (e.g., 'CN=example.com, O=Example Org').
    """
    if not name_tuple:
        return "N/A"

    parts = []
    for rdn in name_tuple:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else "N/A"


def _parse_cert_date(date_str: str | None) -> datetime | None:
    """
    Parse OpenSSL certificate timestamp format (e.g., 'Jan  1 00:00:00 2026 GMT')
    into a timezone-aware UTC datetime object.
    """
    if not date_str:
        return None
    try:
        dt = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def run_ssl_check(target_info: dict, timeout: int = 4) -> dict:
    """
    Connect over SSL/TLS and extract certificate details and expiry status.

    Port selection rule:
        - If scheme == 'https': connect to (hostname, port).
        - If scheme == 'http' and target is NOT local: check default HTTPS port 443.
        - If scheme == 'http' and target IS local: skip gracefully.

    Returns:
        dict with SSL/TLS fields or a clear status/error message.
    """
    hostname = target_info["hostname"]
    scheme = target_info["scheme"]
    is_local = target_info.get("is_local", False)

    # Determine which port to inspect for SSL/TLS
    if scheme == "https":
        port = target_info["port"]
    elif not is_local:
        port = 443
    else:
        return {
            "status": "skipped",
            "reason": "Local HTTP target (no HTTPS port specified)",
            "has_ssl": False,
            "port_checked": None,
        }

    # Build a standard verifying SSL context using system trusted CAs
    context = ssl.create_default_context()

    try:
        # Step 1: Open a TCP connection with the strict timeout
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            # Step 2: Wrap the TCP socket with TLS using SNI (server_hostname)
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                tls_version = tls_sock.version()

                valid_from_dt = _parse_cert_date(cert.get("notBefore"))
                valid_until_dt = _parse_cert_date(cert.get("notAfter"))

                days_remaining = None
                is_expired = False
                expiring_soon = False

                if valid_until_dt is not None:
                    now_utc = datetime.now(timezone.utc)
                    delta = valid_until_dt - now_utc
                    days_remaining = delta.days
                    is_expired = days_remaining < 0
                    expiring_soon = 0 <= days_remaining < 30

                return {
                    "status": "completed",
                    "has_ssl": True,
                    "port_checked": port,
                    "tls_version": tls_version or "Unknown",
                    "issuer": _format_cert_name(cert.get("issuer")),
                    "subject": _format_cert_name(cert.get("subject")),
                    "valid_from": valid_from_dt.strftime("%Y-%m-%d") if valid_from_dt else "N/A",
                    "valid_until": valid_until_dt.strftime("%Y-%m-%d") if valid_until_dt else "N/A",
                    "days_remaining": days_remaining,
                    "is_expired": is_expired,
                    "expiring_soon": expiring_soon,
                }

    except ssl.SSLCertVerificationError as exc:
        # Self-signed, hostname mismatch, or expired certificate caught by verification
        return {
            "status": "error",
            "has_ssl": True,
            "port_checked": port,
            "error": f"Certificate verification failed: {exc.verify_message or exc}",
        }
    except (socket.timeout, TimeoutError):
        return {
            "status": "error",
            "has_ssl": False,
            "port_checked": port,
            "error": f"Connection timed out after {timeout}s on port {port}.",
        }
    except ConnectionRefusedError:
        return {
            "status": "error",
            "has_ssl": False,
            "port_checked": port,
            "error": f"Connection refused on port {port} (service may not support SSL/TLS).",
        }
    except ssl.SSLError as exc:
        return {
            "status": "error",
            "has_ssl": False,
            "port_checked": port,
            "error": f"SSL/TLS error on port {port}: {exc}",
        }
    except OSError as exc:
        return {
            "status": "error",
            "has_ssl": False,
            "port_checked": port,
            "error": f"Network error connecting to {hostname}:{port} - {exc}",
        }
