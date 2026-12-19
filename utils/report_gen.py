"""
utils/report_gen.py

Exports scan results to timestamped JSON and self-contained Jinja2 HTML
reports. Uses Jinja2 autoescaping to safely prevent XSS in rendered reports.
"""

import json
import os
import re
from datetime import datetime

from jinja2 import Environment, FileSystemLoader


def _make_safe_filename_part(hostname: str) -> str:
    """Replace colons, dots, or special characters in hostnames with underscores."""
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "_", hostname or "target")
    return cleaned.strip("_") or "target"


def _build_report_path(scan_results: dict, output_dir: str, extension: str) -> str:
    """Build a safe timestamped output file path inside output_dir."""
    os.makedirs(output_dir, exist_ok=True)
    hostname = scan_results.get("target", {}).get("hostname", "target")
    safe_host = _make_safe_filename_part(hostname)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"recon_{safe_host}_{timestamp}.{extension}"
    return os.path.join(output_dir, filename)


def save_json_report(scan_results: dict, output_dir: str) -> str:
    """
    Save the full scan results dictionary to a timestamped JSON file.

    Returns:
        str: Exact path to the saved JSON report file.
    """
    output_path = _build_report_path(scan_results, output_dir, "json")
    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(scan_results, file, indent=2, default=str)
    return output_path


def save_html_report(
    scan_results: dict,
    output_dir: str,
    template_path: str = "reports/template.html",
) -> str:
    """
    Render scan results into a self-contained HTML report using Jinja2 with
    autoescape enabled (to prevent XSS from untrusted HTTP banners/headers).

    Returns:
        str: Exact path to the saved HTML report file.
    """
    if not os.path.isfile(template_path):
        raise FileNotFoundError(f"HTML report template not found: {template_path}")

    template_dir = os.path.dirname(template_path) or "."
    template_name = os.path.basename(template_path)

    env = Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=True,
    )
    template = env.get_template(template_name)
    rendered_html = template.render(scan=scan_results)

    output_path = _build_report_path(scan_results, output_dir, "html")
    with open(output_path, "w", encoding="utf-8") as file:
        file.write(rendered_html)
    return output_path


def save_markdown_report(scan_results: dict, output_dir: str) -> str:
    """
    Export scan results as a clean, copy-paste-ready Markdown (.md) report.

    Returns:
        str: Exact path to the saved Markdown report file.
    """
    target = scan_results.get("target", {})
    score_data = scan_results.get("score_summary", {})
    ssl_data = scan_results.get("ssl_check", {})
    port_data = scan_results.get("port_scan", {})
    http_data = scan_results.get("http_audit", {})
    deep_data = scan_results.get("http_deep_audit", {})
    sub_data = scan_results.get("subdomains", {})
    dir_data = scan_results.get("dir_enum", {})

    score = score_data.get("score")
    score_display = "N/A (Incomplete)" if score is None else f"{score}/100"
    grade = score_data.get("grade", "Incomplete")
    risk_level = score_data.get("risk_level", "Unknown")
    open_ports = port_data.get("open_ports", [])
    waf_cdn = ", ".join(deep_data.get("waf_cdn", [])) or "None detected"

    lines = [
        "# Automated Web Recon & Security Audit Report",
        "",
        f"- **Target URL:** `{target.get('url', 'N/A')}`",
        f"- **Scan Mode:** `{scan_results.get('mode', 'N/A')}`",
        f"- **Timestamp (UTC):** `{scan_results.get('timestamp', 'N/A')}`",
        "",
        "> **Authorized & Educational Use Only:** Generated strictly for educational review and authorized testing.",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Security Score | {score_display} |",
        f"| Letter Grade | {grade} |",
        f"| Risk Level | {risk_level} |",
        f"| Total Issues | {score_data.get('total_issues', 0)} |",
        f"| Open Ports | {len(open_ports)} |",
        f"| Passive WAF / CDN | {waf_cdn} |",
        "",
    ]

    if score_data.get("incomplete"):
        lines.extend(
            [
                f"> **Incomplete Audit:** {score_data.get('incomplete_reason', 'Primary HTTP audit failed.')}",
                "",
            ]
        )

    # Deductions & Remediation
    lines.extend(["## Score Deductions & Remediation", ""])
    deductions = score_data.get("deductions", [])
    if deductions:
        lines.extend(
            [
                "| Category | Issue | Severity | Penalty | Remediation |",
                "| --- | --- | --- | ---: | --- |",
            ]
        )
        for item in deductions:
            lines.append(
                f"| {item.get('category', '')} | {item.get('issue', '')} | "
                f"{item.get('severity', '')} | -{item.get('penalty', 0)} | "
                f"{item.get('remediation', '')} |"
            )
    else:
        lines.append("No security score deductions recorded.")
    lines.append("")

    # Open Ports
    lines.extend(["## Open TCP Ports", ""])
    if port_data.get("status") == "error":
        lines.append(f"Error: {port_data.get('error', 'Port scan failed')}")
    elif open_ports:
        lines.extend(
            [
                "| Port | Service | Risk | Banner | Note |",
                "| ---: | --- | --- | --- | --- |",
            ]
        )
        for p in open_ports:
            banner = str(p.get("banner", "N/A")).replace("|", "\\|")
            lines.append(
                f"| {p.get('port')} | {p.get('service', 'Unknown')} | "
                f"{p.get('risk', 'Info')} | `{banner}` | {p.get('note', '')} |"
            )
    else:
        lines.append("No open ports detected.")
    lines.append("")

    # HTTP Security Headers
    lines.extend(["## HTTP Security Headers", ""])
    if http_data.get("status") == "error":
        lines.append(f"Error: {http_data.get('error', 'HTTP audit failed')}")
    else:
        sec_headers = http_data.get("security_headers", {})
        if sec_headers:
            lines.extend(
                [
                    "| Header | Present | Severity | Value / Remediation |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for name, info in sec_headers.items():
                present = "Yes" if info.get("present") else "No"
                detail = info.get("value") if info.get("present") else info.get("remediation", "")
                detail = str(detail).replace("|", "\\|")
                lines.append(f"| {name} | {present} | {info.get('severity', 'Info')} | {detail} |")
        else:
            lines.append("No header audit data recorded.")
    lines.append("")

    # Deep HTTP/HTTPS Audit
    lines.extend(["## Deep HTTP & HTTPS Configuration Audit", ""])
    if deep_data.get("status") == "error":
        lines.append(f"Error: {deep_data.get('error', 'Deep HTTP audit failed')}")
    elif deep_data.get("status") == "completed":
        rh = deep_data.get("redirect_hsts", {})
        if not rh.get("redirect_checked"):
            redir_text = "Skipped (local target)"
        elif rh.get("redirects_to_https"):
            redir_text = f"Redirects to HTTPS (HTTP {rh.get('redirect_status')})"
        else:
            redir_text = f"No HTTPS redirect (HTTP {rh.get('redirect_status')})"

        csp = deep_data.get("csp", {})
        if not csp.get("present"):
            csp_text = "Not present"
        elif csp.get("findings"):
            csp_text = "; ".join(f.get("issue", "") for f in csp["findings"])
        else:
            csp_text = "Strong / No issues"

        cors = deep_data.get("cors", {})
        methods = deep_data.get("methods", {})
        risky = ", ".join(methods.get("risky_methods", [])) or "None"
        allowed = ", ".join(methods.get("allowed_methods", [])) or "Not advertised"

        lines.extend(
            [
                f"- **HTTPS Redirect:** {redir_text}",
                f"- **Weak CSP:** {csp_text}",
                f"- **CORS Check:** {cors.get('severity', 'Info')} — {cors.get('issue', 'N/A')}",
                f"- **Allowed Methods (OPTIONS):** {allowed} (Risky: {risky})",
                f"- **Passive WAF / CDN:** {waf_cdn}",
            ]
        )
    else:
        lines.append("Skipped or unavailable.")
    lines.append("")

    # SSL/TLS Summary
    lines.extend(["## SSL/TLS Summary", ""])
    if ssl_data.get("status") == "skipped":
        lines.append(f"Skipped: {ssl_data.get('reason', 'N/A')}")
    elif ssl_data.get("status") == "error":
        lines.append(f"Error: {ssl_data.get('error', 'SSL check failed')}")
    else:
        lines.extend(
            [
                f"- **TLS Version:** `{ssl_data.get('tls_version', 'N/A')}`",
                f"- **Issuer:** {ssl_data.get('issuer', 'N/A')}",
                f"- **Valid Until:** `{ssl_data.get('valid_until', 'N/A')}` ({ssl_data.get('days_remaining', 'N/A')} days remaining)",
                f"- **Expired:** {ssl_data.get('is_expired', False)}",
            ]
        )
    lines.append("")

    # Subdomains & Directories
    lines.extend(["## Subdomains & Directories", ""])
    if sub_data.get("status") == "skipped":
        lines.append(f"- **Subdomains:** Skipped ({sub_data.get('reason', 'N/A')})")
    elif sub_data.get("status") == "error":
        lines.append(f"- **Subdomains:** Error ({sub_data.get('error', 'N/A')})")
    else:
        lines.append(f"- **Subdomains Found:** {sub_data.get('total_found', 0)}")

    if dir_data.get("status") == "skipped":
        lines.append(f"- **Directory Enumeration:** Skipped ({dir_data.get('reason', 'N/A')})")
    elif dir_data.get("status") == "error":
        lines.append(f"- **Directory Enumeration:** Error ({dir_data.get('error', 'N/A')})")
    else:
        dir_findings = dir_data.get("findings", [])
        lines.append(
            f"- **Directories / Paths Found:** {len(dir_findings)} "
            f"(checked {dir_data.get('checked_count', 0)})"
        )
        for item in dir_findings:
            lines.append(f"  - `{item.get('status_code')}` `{item.get('path')}`")
    lines.append("")

    output_path = _build_report_path(scan_results, output_dir, "md")
    with open(output_path, "w", encoding="utf-8") as file:
        file.write("\n".join(lines))
    return output_path
