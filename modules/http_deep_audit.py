"""
modules/http_deep_audit.py

Non-destructive deep HTTP/HTTPS configuration analyzer.
Performs 5 safe configuration checks without sending any exploit payloads:
    1. HTTPS redirect & HSTS strength check
    2. Weak Content-Security-Policy (CSP) directive parser
    3. CORS header reflection check (benign Origin header)
    4. Passive HTTP methods audit via a single OPTIONS request
    5. Passive WAF / CDN fingerprinting from standard headers & cookie names
"""

import re
import requests

# Custom User-Agent header identifying this educational audit tool
DEFAULT_HEADERS = {
    "User-Agent": "WebReconAuditTool/1.0 (Educational Cybersecurity Project)"
}

# Benign test origin used solely to observe CORS header behavior
TEST_ORIGIN = "https://untrusted.example.invalid"

# Potentially risky HTTP methods if advertised in Allow / ACAM headers
RISKY_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT"}

# Passive WAF / CDN header and cookie indicators
# Format: provider_name -> list of lowercase substrings to look for
WAF_CDN_SIGNATURES = {
    "Cloudflare": ["cf-ray", "cf-cache-status", "__cf_bm", "cf_clearance", "cloudflare"],
    "Akamai": ["x-akamai-transformed", "akamai", "ak_bmsc", "bm_sz"],
    "Sucuri": ["x-sucuri-id", "x-sucuri-cache", "sucuri"],
    "AWS CloudFront / ELB": ["x-amzn-requestid", "x-amz-cf-id", "awselb", "cloudfront"],
    "Imperva / Incapsula": ["incap_ses", "visid_incap", "x-iinfo", "incapsula"],
    "Fastly": ["x-served-by", "x-fastly-request-id", "fastly"],
    "Generic CDN": ["x-cdn"],
}


def _check_https_redirect_and_hsts(
    session: requests.Session,
    target_info: dict,
    main_headers: dict,
    is_https: bool,
    timeout: int,
    rate_limiter=None,
) -> dict:
    """
    Check if public http://{hostname} redirects to https:// and evaluate
    Strict-Transport-Security strength when present on HTTPS.
    """
    hostname = target_info["hostname"]
    is_local = target_info.get("is_local", False)

    result = {
        "redirect_checked": False,
        "redirects_to_https": None,
        "redirect_status": None,
        "redirect_location": None,
        "hsts_present": False,
        "hsts_max_age": None,
        "hsts_weak_max_age": False,
        "hsts_include_subdomains": False,
    }

    # 1. Check HTTP -> HTTPS redirect for public targets only
    if not is_local:
        result["redirect_checked"] = True
        try:
            if rate_limiter is not None:
                rate_limiter.wait()
            http_resp = session.get(
                f"http://{hostname}",
                headers=DEFAULT_HEADERS,
                allow_redirects=False,
                timeout=timeout,
            )
            location = http_resp.headers.get("Location", "")
            result["redirect_status"] = http_resp.status_code
            result["redirect_location"] = location or None
            result["redirects_to_https"] = (
                http_resp.status_code in (301, 302, 308)
                and location.lower().startswith("https://")
            )
        except requests.exceptions.RequestException:
            result["redirects_to_https"] = False

    # 2. Evaluate HSTS strength if response was served over HTTPS
    if is_https:
        hsts_value = main_headers.get("Strict-Transport-Security", "")
        if hsts_value:
            result["hsts_present"] = True
            hsts_lower = hsts_value.lower()
            result["hsts_include_subdomains"] = "includesubdomains" in hsts_lower

            match = re.search(r"max-age\s*=\s*(\d+)", hsts_lower)
            if match:
                max_age = int(match.group(1))
                result["hsts_max_age"] = max_age
                # Less than 1 year (31536000 seconds) is considered weak
                result["hsts_weak_max_age"] = max_age < 31536000

    return result


def _parse_weak_csp(main_headers: dict) -> dict:
    """
    Parse Content-Security-Policy (CSP) directives if present and flag common
    weak patterns such as 'unsafe-inline', 'unsafe-eval', wildcard '*', or
    missing object-src 'none'.
    """
    csp_header = main_headers.get("Content-Security-Policy")
    if not csp_header:
        return {"present": False, "findings": []}

    directives: dict[str, list[str]] = {}
    for part in csp_header.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]

    findings: list[dict] = []

    all_values = " ".join(" ".join(vals) for vals in directives.values())
    if "'unsafe-inline'" in all_values:
        findings.append(
            {
                "severity": "Medium",
                "issue": "CSP allows 'unsafe-inline'",
                "remediation": "Replace 'unsafe-inline' with nonces or SHA-256 hashes.",
            }
        )
    if "'unsafe-eval'" in all_values:
        findings.append(
            {
                "severity": "Medium",
                "issue": "CSP allows 'unsafe-eval'",
                "remediation": "Remove 'unsafe-eval' and avoid dynamic code evaluation.",
            }
        )

    for directive in ("default-src", "script-src"):
        if "*" in directives.get(directive, []):
            findings.append(
                {
                    "severity": "Medium",
                    "issue": f"CSP uses wildcard '*' in {directive}",
                    "remediation": f"Restrict {directive} to explicit trusted origins.",
                }
            )

    object_src = directives.get("object-src")
    if not object_src or "'none'" not in object_src:
        findings.append(
            {
                "severity": "Low",
                "issue": "CSP missing object-src 'none'",
                "remediation": "Add \"object-src 'none'\" to block legacy plugin content.",
            }
        )

    return {"present": True, "findings": findings}


def _check_cors(session: requests.Session, url: str, timeout: int, rate_limiter=None) -> dict:
    """
    Send a benign GET request with an untrusted Origin header and inspect
    Access-Control-Allow-Origin and Access-Control-Allow-Credentials.
    """
    cors_headers = dict(DEFAULT_HEADERS)
    cors_headers["Origin"] = TEST_ORIGIN

    try:
        if rate_limiter is not None:
            rate_limiter.wait()
        resp = session.get(url, headers=cors_headers, allow_redirects=True, timeout=timeout)
    except requests.exceptions.RequestException as exc:
        return {"status": "error", "error": f"CORS check failed: {exc}", "severity": "Info"}

    acao = resp.headers.get("Access-Control-Allow-Origin")
    acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"

    severity = "OK"
    issue = "No unsafe CORS reflection detected."
    remediation = "None required."

    if acao == TEST_ORIGIN and acac:
        severity = "High"
        issue = "Server reflects untrusted Origin with Access-Control-Allow-Credentials: true"
        remediation = "Validate Origin against a strict allowlist instead of reflecting arbitrary origins."
    elif acao == "*" and acac:
        severity = "Medium"
        issue = "Wildcard ACAO '*' combined with Access-Control-Allow-Credentials: true"
        remediation = "Do not combine wildcard origins with credentialed CORS responses."
    elif acao == TEST_ORIGIN:
        severity = "Medium"
        issue = "Server reflects untrusted Origin (without credentials)"
        remediation = "Restrict Access-Control-Allow-Origin to trusted domains only."

    return {
        "status": "completed",
        "acao": acao,
        "acac": acac,
        "severity": severity,
        "issue": issue,
        "remediation": remediation,
    }


def _check_http_methods(session: requests.Session, url: str, timeout: int, rate_limiter=None) -> dict:
    """
    Send a single non-destructive OPTIONS request and inspect the Allow and
    Access-Control-Allow-Methods headers. Does NOT execute PUT/DELETE/TRACE.
    """
    try:
        if rate_limiter is not None:
            rate_limiter.wait()
        resp = session.options(url, headers=DEFAULT_HEADERS, allow_redirects=True, timeout=timeout)
    except requests.exceptions.RequestException as exc:
        return {
            "status": "error",
            "error": f"OPTIONS request failed: {exc}",
            "allowed_methods": [],
            "risky_methods": [],
        }

    raw_methods = []
    for header_name in ("Allow", "Access-Control-Allow-Methods"):
        header_val = resp.headers.get(header_name)
        if header_val:
            raw_methods.extend(m.strip().upper() for m in header_val.split(",") if m.strip())

    allowed_methods = sorted(set(raw_methods))
    risky_found = sorted(m for m in allowed_methods if m in RISKY_METHODS)

    return {
        "status": "completed",
        "allowed_methods": allowed_methods,
        "risky_methods": risky_found,
        "remediation": (
            f"Disable unnecessary advertised methods ({', '.join(risky_found)}) in server config."
            if risky_found
            else "None required."
        ),
    }


def _detect_waf_cdn(main_headers: dict) -> list[str]:
    """
    Passively identify common WAF/CDN providers using only standard response
    header names/values and Set-Cookie names returned from the initial GET.
    """
    evidence_parts = []
    for key, value in main_headers.items():
        evidence_parts.append(key.lower())
        if key.lower() in ("server", "via", "set-cookie", "x-cdn", "x-served-by"):
            evidence_parts.append(str(value).lower())

    evidence = " ".join(evidence_parts)
    detected = []
    for provider, indicators in WAF_CDN_SIGNATURES.items():
        if any(indicator in evidence for indicator in indicators):
            detected.append(provider)

    return sorted(set(detected))


def run_http_deep_audit(target_info: dict, timeout: int = 5, rate_limiter=None) -> dict:
    """
    Run the 5 non-destructive HTTP/HTTPS deep configuration checks.

    Args:
        target_info (dict): Output dict from utils.validator.validate_and_parse_target().
        timeout (int): Per-request timeout in seconds (default: 5).
        rate_limiter: Optional RateLimiter instance to throttle HTTP requests.

    Returns:
        dict with status, redirect_hsts, csp, cors, methods, and waf_cdn.
    """
    url = target_info["url"]
    is_local = target_info.get("is_local", False)

    with requests.Session() as session:
        if is_local:
            session.trust_env = False

        try:
            if rate_limiter is not None:
                rate_limiter.wait()
            main_resp = session.get(
                url,
                headers=DEFAULT_HEADERS,
                allow_redirects=True,
                timeout=timeout,
            )
        except requests.exceptions.RequestException as exc:
            return {"status": "error", "error": f"Deep HTTP audit request failed: {exc}"}

        is_https = main_resp.url.lower().startswith("https://")
        main_headers = main_resp.headers

        redirect_hsts = _check_https_redirect_and_hsts(
            session, target_info, main_headers, is_https, timeout, rate_limiter=rate_limiter
        )
        csp_result = _parse_weak_csp(main_headers)
        cors_result = _check_cors(session, main_resp.url, timeout, rate_limiter=rate_limiter)
        methods_result = _check_http_methods(
            session, main_resp.url, timeout, rate_limiter=rate_limiter
        )
        waf_cdn = _detect_waf_cdn(main_headers)

    return {
        "status": "completed",
        "redirect_hsts": redirect_hsts,
        "csp": csp_result,
        "cors": cors_result,
        "methods": methods_result,
        "waf_cdn": waf_cdn,
    }
