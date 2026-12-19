"""
modules/dns_whois.py

Performs DNS record resolution and WHOIS domain lookups.
Uses standard library `socket`, `dnspython`, and `python-whois` with strict
4-second timeouts so scans never hang.
"""

import socket
from datetime import datetime, timezone

import dns.exception
import dns.resolver
import whois

# Strict timeout (in seconds) for DNS operations
DNS_TIMEOUT = 4

# Record types queried in 'full' mode
FULL_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT"]


def _resolve_ipv4_socket(hostname: str, timeout: int = DNS_TIMEOUT) -> list[str]:
    """
    Fallback IPv4 resolution using Python's built-in socket module.
    Saves and restores the process-wide default timeout to avoid side effects.
    """
    previous_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        ip_addr = socket.gethostbyname(hostname)
        return [ip_addr] if ip_addr else []
    except (socket.gaierror, socket.timeout, OSError):
        return []
    finally:
        socket.setdefaulttimeout(previous_timeout)


def _normalize_whois_date(value):
    """
    WHOIS libraries sometimes return a single datetime, a list of datetimes,
    a string, or None. Return a timezone-aware datetime object or None.
    """
    if isinstance(value, list):
        # Pick the first valid date entry in the list
        value = value[0] if value else None

    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    return None


def _query_dns_records(hostname: str, record_types: list[str]) -> dict:
    """
    Query the requested DNS record types using dnspython with strict timeouts.
    Missing record types are stored as empty lists rather than raising errors.
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT

    records: dict[str, list[str]] = {}

    for rtype in record_types:
        try:
            answers = resolver.resolve(hostname, rtype)
            records[rtype] = [rdata.to_text().strip('"') for rdata in answers]
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
        ):
            records[rtype] = []

    return records


def _fetch_whois_info(hostname: str) -> dict:
    """
    Fetch basic WHOIS registration metadata for a public domain.
    All exceptions are caught so WHOIS failures never crash the scan.
    """
    try:
        data = whois.whois(hostname)

        creation_dt = _normalize_whois_date(getattr(data, "creation_date", None))
        expiration_dt = _normalize_whois_date(getattr(data, "expiration_date", None))

        domain_age_days = None
        if creation_dt is not None:
            now_utc = datetime.now(timezone.utc)
            domain_age_days = max(0, (now_utc - creation_dt).days)

        registrar = getattr(data, "registrar", None)
        if isinstance(registrar, list):
            registrar = registrar[0] if registrar else None

        return {
            "registrar": registrar or "N/A",
            "creation_date": creation_dt.strftime("%Y-%m-%d") if creation_dt else "N/A",
            "expiration_date": expiration_dt.strftime("%Y-%m-%d") if expiration_dt else "N/A",
            "domain_age_days": domain_age_days,
        }
    except Exception as exc:
        return {"error": f"WHOIS lookup failed: {exc}"}


def run_dns_whois(target_info: dict, mode: str = "full") -> dict:
    """
    Run DNS resolution (and WHOIS lookup in 'full' mode) for the target.

    Args:
        target_info (dict): Output dictionary from utils.validator.validate_and_parse_target().
        mode (str): 'quick' (only IPv4 A records, skip WHOIS) or 'full'.

    Returns:
        dict containing status, ip_addresses, dns_records, and whois metadata.
    """
    hostname = target_info["hostname"]

    # Skip public DNS and WHOIS queries for localhost or private IP targets
    if target_info.get("is_local", False):
        return {
            "status": "skipped",
            "reason": "Local or private network target",
            "ip_addresses": [hostname],
            "dns_records": {},
            "whois": {},
        }

    # Decide which DNS record types to query based on scan mode
    record_types = ["A"] if mode == "quick" else FULL_RECORD_TYPES
    dns_records = _query_dns_records(hostname, record_types)

    # Gather IPv4 addresses from A records, with socket fallback if empty
    ip_addresses = list(dns_records.get("A", []))
    if not ip_addresses:
        ip_addresses = _resolve_ipv4_socket(hostname, timeout=DNS_TIMEOUT)

    # Only run WHOIS in 'full' mode to keep 'quick' mode fast
    if mode == "full":
        whois_info = _fetch_whois_info(hostname)
    else:
        whois_info = {"status": "skipped", "reason": "Skipped in quick mode"}

    return {
        "status": "completed",
        "mode": mode,
        "ip_addresses": ip_addresses,
        "dns_records": dns_records,
        "whois": whois_info,
    }
