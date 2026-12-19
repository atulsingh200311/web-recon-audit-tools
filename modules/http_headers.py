"""
modules/http_headers.py

Audits HTTP response security headers, technology disclosure headers, and
cookie security flags using `requests` with a strict timeout.
"""

import re
import requests

# Custom User-Agent header identifying this educational audit tool
DEFAULT_HEADERS = {
    "User-Agent": "WebReconAuditTool/1.0 (Educational Cybersecurity Project)"
}

# Core OWASP HTTP security headers to audit:
# header_name -> (missing_severity, short_remediation_tip)
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "Medium",
        "Add a CSP header to restrict allowed script, style, and resource origins.",
    ),
    "Strict-Transport-Security": (
        "Medium",
        "Enable HSTS (max-age=31536000; includeSubDomains) on HTTPS sites.",
    ),
    "X-Frame-Options": (
        "Medium",
        "Set X-Frame-Options to DENY or SAMEORIGIN to help prevent clickjacking.",
    ),
    "X-Content-Type-Options": (
        "Low",
        "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.",
    ),
    "Referrer-Policy": (
        "Low",
        "Set Referrer-Policy (e.g., strict-origin-when-cross-origin) to limit referrer leaks.",
    ),
    "Permissions-Policy": (
        "Low",
        "Define a Permissions-Policy header to restrict sensitive browser features.",
    ),
}

# Headers that can reveal server software or framework versions
TECH_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "Via"]

# Simple pattern to detect version numbers like "1.2", "2.4.57", or "3.14"
VERSION_REGEX = re.compile(r"\d+\.\d+")


def _audit_cookies(response: requests.Response) -> list[dict]:
    """
    Inspect all Set-Cookie headers returned by the server for missing
    security attributes: HttpOnly, Secure, and SameSite.
    """
    raw_cookies = []

    # requests/urllib3 exposes multiple Set-Cookie headers via response.raw.headers
    if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "getlist"):
        raw_cookies = response.raw.headers.getlist("Set-Cookie")
    elif "Set-Cookie" in response.headers:
        raw_cookies = [response.headers["Set-Cookie"]]

    cookie_results = []
    for raw_cookie in raw_cookies:
        parts = [part.strip() for part in raw_cookie.split(";") if part.strip()]
        if not parts:
            continue

        # The first part is always "cookie_name=cookie_value"
        cookie_name = parts[0].split("=", 1)[0].strip()
        attr_lower = {part.split("=", 1)[0].strip().lower() for part in parts[1:]}

        has_httponly = "httponly" in attr_lower
        has_secure = "secure" in attr_lower
        has_samesite = "samesite" in attr_lower

        missing_flags = []
        if not has_httponly:
            missing_flags.append("HttpOnly")
        if not has_secure:
            missing_flags.append("Secure")
        if not has_samesite:
            missing_flags.append("SameSite")

        cookie_results.append(
            {
                "name": cookie_name,
                "httponly": has_httponly,
                "secure": has_secure,
                "samesite": has_samesite,
                "missing_flags": missing_flags,
            }
        )

    return cookie_results


def run_http_audit(target_info: dict, timeout: int = 5, rate_limiter=None) -> dict:
    """
    Fetch the target URL and audit OWASP security headers, tech-stack
    disclosure headers, and Set-Cookie flags.

    Args:
        target_info (dict): Output dict from utils.validator.validate_and_parse_target().
        timeout (int): Request timeout in seconds (default: 5).
        rate_limiter: Optional RateLimiter instance to throttle HTTP requests.

    Returns:
        dict with status, final_url, status_code, security_headers,
        tech_stack, and cookies (or error details on failure).
    """
    url = target_info["url"]
    is_local = target_info.get("is_local", False)

    try:
        # Use a Session so we can disable proxy environment variables for local targets
        with requests.Session() as session:
            if is_local:
                session.trust_env = False
            if rate_limiter is not None:
                rate_limiter.wait()
            response = session.get(
                url,
                headers=DEFAULT_HEADERS,
                allow_redirects=True,
                timeout=timeout,
            )
    except requests.exceptions.SSLError as exc:
        return {"status": "error", "error": f"SSL error fetching {url}: {exc}"}
    except requests.exceptions.Timeout:
        return {"status": "error", "error": f"HTTP request timed out after {timeout}s."}
    except requests.exceptions.ConnectionError as exc:
        return {"status": "error", "error": f"Connection failed for {url}: {exc}"}
    except requests.exceptions.RequestException as exc:
        return {"status": "error", "error": f"HTTP request error: {exc}"}

    final_url = response.url
    is_https = final_url.lower().startswith("https://")
    resp_headers = response.headers

    # 1. Audit the 6 core OWASP security headers
    header_findings = {}
    for header_name, (default_severity, remediation) in SECURITY_HEADERS.items():
        value = resp_headers.get(header_name)
        present = bool(value)

        if present:
            severity = "OK"
            tip = "Present."
        elif header_name == "Strict-Transport-Security" and not is_https:
            # HSTS only applies to HTTPS responses
            severity = "Info"
            tip = "N/A on plain HTTP; enable HTTPS and then add HSTS."
        else:
            severity = default_severity
            tip = remediation

        header_findings[header_name] = {
            "present": present,
            "value": value,
            "severity": severity,
            "remediation": tip,
        }

    # 2. Extract technology disclosure headers and flag exposed version numbers
    tech_stack = {}
    for header_name in TECH_HEADERS:
        value = resp_headers.get(header_name)
        if value:
            tech_stack[header_name] = {
                "value": value,
                "version_exposed": bool(VERSION_REGEX.search(value)),
            }

    # 3. Audit Set-Cookie security attributes
    cookies = _audit_cookies(response)

    return {
        "status": "completed",
        "final_url": final_url,
        "status_code": response.status_code,
        "is_https": is_https,
        "security_headers": header_findings,
        "tech_stack": tech_stack,
        "cookies": cookies,
    }
