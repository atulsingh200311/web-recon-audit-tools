"""
utils/scoring.py

Transparent security scoring and risk grading engine.
Starts at 100 and deducts points based on findings from each module,
returning the final score, letter grade, risk level, and detailed deductions.
"""

# Sensitive path keywords that indicate exposed config/backup/debug files if HTTP 200
SENSITIVE_PATH_KEYWORDS = (
    ".env",
    ".git/head",
    ".git/config",
    "backup",
    "config",
    "phpinfo.php",
    "dump.sql",
    ".htpasswd",
)


def _assign_grade_and_risk(score: int) -> tuple[str, str]:
    """Map a 0-100 numeric score to a letter grade and human-readable risk level."""
    if score >= 90:
        return "A", "Low"
    if score >= 80:
        return "B", "Low"
    if score >= 65:
        return "C", "Moderate"
    if score >= 50:
        return "D", "High"
    return "F", "Critical"


def _add_deduction(
    deductions: list[dict],
    category: str,
    issue: str,
    severity: str,
    penalty: int,
    remediation: str,
) -> int:
    """Append a structured deduction record and return its penalty value."""
    deductions.append(
        {
            "category": category,
            "issue": issue,
            "severity": severity,
            "penalty": penalty,
            "remediation": remediation,
        }
    )
    return penalty


def calculate_security_score(scan_results: dict) -> dict:
    """
    Calculate an overall security score (0-100) from combined scan results.

    Args:
        scan_results (dict): Combined results dictionary containing:
            target, dns_whois, ssl_check, subdomains, port_scan, http_audit, dir_enum.

    Returns:
        dict: {"score", "grade", "risk_level", "deductions", "total_issues"}
    """
    score = 100
    deductions: list[dict] = []

    target_info = scan_results.get("target", {})
    ssl_info = scan_results.get("ssl_check", {})
    port_info = scan_results.get("port_scan", {})
    http_info = scan_results.get("http_audit") or scan_results.get("http_headers") or {}
    dir_info = scan_results.get("dir_enum", {})

    # 1. SSL/TLS Certificate Audit (skip penalty if skipped for local HTTP)
    if ssl_info.get("status") != "skipped":
        has_ssl = ssl_info.get("has_ssl", False)
        is_expired = ssl_info.get("is_expired", False)
        expiring_soon = ssl_info.get("expiring_soon", False)
        is_public_or_https = target_info.get("scheme") == "https" or not target_info.get("is_local", False)

        if is_expired:
            score -= _add_deduction(
                deductions,
                category="SSL/TLS",
                issue="SSL/TLS certificate is expired",
                severity="High",
                penalty=20,
                remediation="Renew the TLS certificate immediately.",
            )
        elif not has_ssl and is_public_or_https:
            score -= _add_deduction(
                deductions,
                category="SSL/TLS",
                issue="SSL/TLS unavailable or failed on public/HTTPS target",
                severity="High",
                penalty=20,
                remediation="Enable valid HTTPS/TLS with a trusted CA certificate.",
            )
        elif expiring_soon:
            days_left = ssl_info.get("days_remaining")
            score -= _add_deduction(
                deductions,
                category="SSL/TLS",
                issue=f"SSL/TLS certificate expires soon ({days_left} days remaining)",
                severity="Medium",
                penalty=10,
                remediation="Plan certificate renewal before expiration.",
            )

    # 2. Open TCP Ports
    for port_item in port_info.get("open_ports", []):
        risk = port_item.get("risk", "Info")
        port_num = port_item.get("port")
        service = port_item.get("service", "Unknown")

        if risk == "High":
            score -= _add_deduction(
                deductions,
                category="Open Ports",
                issue=f"High-risk port {port_num} ({service}) is open",
                severity="High",
                penalty=15,
                remediation=port_item.get("note", "Restrict access or disable the service."),
            )
        elif risk == "Medium":
            score -= _add_deduction(
                deductions,
                category="Open Ports",
                issue=f"Medium-risk port {port_num} ({service}) is open",
                severity="Medium",
                penalty=8,
                remediation=port_item.get("note", "Verify access controls and firewall rules."),
            )

    # 3. HTTP Security Headers (only if audit succeeded)
    if http_info.get("status") == "completed":
        for header_name, info in http_info.get("security_headers", {}).items():
            if info.get("present"):
                continue

            severity = info.get("severity", "Info")
            if severity == "Medium":
                score -= _add_deduction(
                    deductions,
                    category="HTTP Headers",
                    issue=f"Missing header: {header_name}",
                    severity="Medium",
                    penalty=7,
                    remediation=info.get("remediation", "Add the recommended security header."),
                )
            elif severity == "Low":
                score -= _add_deduction(
                    deductions,
                    category="HTTP Headers",
                    issue=f"Missing header: {header_name}",
                    severity="Low",
                    penalty=4,
                    remediation=info.get("remediation", "Add the recommended security header."),
                )
            # Severity 'Info' (e.g., HSTS on plain HTTP) is not penalized

        # 4. Tech-Stack / Version Disclosure (-5 once if any version is exposed)
        exposed_headers = [
            name
            for name, info in http_info.get("tech_stack", {}).items()
            if info.get("version_exposed")
        ]
        if exposed_headers:
            score -= _add_deduction(
                deductions,
                category="Tech Disclosure",
                issue=f"Version exposed in header(s): {', '.join(exposed_headers)}",
                severity="Low",
                penalty=5,
                remediation="Suppress or genericize server/framework version headers.",
            )

        # 5. Cookie Security Flags (-5 per issue, capped at -15 total)
        cookie_penalty_total = 0
        for cookie in http_info.get("cookies", []):
            missing = cookie.get("missing_flags", [])
            if not missing:
                continue

            if cookie_penalty_total >= 15:
                break

            penalty = min(5, 15 - cookie_penalty_total)
            cookie_penalty_total += penalty
            score -= _add_deduction(
                deductions,
                category="Cookies",
                issue=f"Cookie '{cookie.get('name')}' missing: {', '.join(missing)}",
                severity="Medium",
                penalty=penalty,
                remediation="Set HttpOnly, Secure, and SameSite flags on sensitive cookies.",
            )

    # 6. Sensitive Directories returning HTTP 200 (-15 each)
    for finding in dir_info.get("findings", []):
        if finding.get("status_code") != 200:
            continue

        path_lower = finding.get("path", "").lower()
        if any(keyword in path_lower for keyword in SENSITIVE_PATH_KEYWORDS):
            score -= _add_deduction(
                deductions,
                category="Sensitive Paths",
                issue=f"Sensitive path accessible (HTTP 200): {finding.get('path')}",
                severity="High",
                penalty=15,
                remediation="Remove or restrict public access to sensitive files/directories.",
            )

    # 7. Deep HTTP & HTTPS Configuration Audit
    deep_info = scan_results.get("http_deep_audit", {})
    if deep_info.get("status") == "completed":
        # a) HTTPS redirect & HSTS strength
        rh = deep_info.get("redirect_hsts", {})
        if rh.get("redirect_checked") and rh.get("redirects_to_https") is False:
            score -= _add_deduction(
                deductions,
                category="HTTPS Config",
                issue="HTTP does not redirect to HTTPS on public target",
                severity="Medium",
                penalty=10,
                remediation="Configure a permanent 301/308 redirect from HTTP to HTTPS.",
            )
        if rh.get("hsts_present") and rh.get("hsts_weak_max_age"):
            score -= _add_deduction(
                deductions,
                category="HTTPS Config",
                issue=f"Weak HSTS max-age ({rh.get('hsts_max_age')}s < 31536000s)",
                severity="Low",
                penalty=4,
                remediation="Set HSTS max-age to at least 31536000 (1 year).",
            )

        # b) Weak CSP findings (-6 each for Medium-severity issues)
        for csp_item in deep_info.get("csp", {}).get("findings", []):
            if csp_item.get("severity") == "Medium":
                score -= _add_deduction(
                    deductions,
                    category="CSP Policy",
                    issue=csp_item.get("issue", "Weak CSP directive"),
                    severity="Medium",
                    penalty=6,
                    remediation=csp_item.get("remediation", "Tighten CSP directives."),
                )

        # c) High-severity CORS misconfiguration (-15)
        cors = deep_info.get("cors", {})
        if cors.get("severity") == "High":
            score -= _add_deduction(
                deductions,
                category="CORS",
                issue=cors.get("issue", "Unsafe CORS reflection with credentials"),
                severity="High",
                penalty=15,
                remediation=cors.get("remediation", "Validate Origin against a strict allowlist."),
            )

        # d) Risky HTTP methods advertised (-6 if any risky method is advertised)
        risky_methods = deep_info.get("methods", {}).get("risky_methods", [])
        if risky_methods:
            score -= _add_deduction(
                deductions,
                category="HTTP Methods",
                issue=f"Risky HTTP methods advertised: {', '.join(risky_methods)}",
                severity="Medium",
                penalty=6,
                remediation=deep_info.get("methods", {}).get(
                    "remediation", "Disable unnecessary HTTP methods."
                ),
            )

    # Fail-closed check: if the primary HTTP audit failed, never certify 100/A
    http_failed = http_info.get("status") == "error"
    deep_failed = deep_info.get("status") == "error"
    if http_failed or (http_failed and deep_failed):
        return {
            "score": None,
            "grade": "Incomplete",
            "risk_level": "Unknown",
            "incomplete": True,
            "incomplete_reason": "Primary HTTP header audit failed; score cannot be certified.",
            "deductions": deductions,
            "total_issues": len(deductions),
        }

    # Clamp final score strictly between 0 and 100
    final_score = max(0, min(100, score))
    grade, risk_level = _assign_grade_and_risk(final_score)

    return {
        "score": final_score,
        "grade": grade,
        "risk_level": risk_level,
        "incomplete": False,
        "incomplete_reason": None,
        "deductions": deductions,
        "total_issues": len(deductions),
    }
