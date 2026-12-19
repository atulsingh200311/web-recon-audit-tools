"""
main.py

Entry point for the Automated Web Recon & Security Audit Tool.
Phase 7: Full automated pipeline with JSON and self-contained Jinja2 HTML
report export, security scoring, and scan diff comparison.
"""

import argparse
import sys
from datetime import datetime, timezone

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from modules.dir_enum import run_dir_enum
from modules.dns_whois import run_dns_whois
from modules.http_deep_audit import run_http_deep_audit
from modules.http_headers import run_http_audit
from modules.port_scanner import run_port_scan
from modules.ssl_check import run_ssl_check
from modules.subdomain_enum import run_subdomain_enum
from utils.diff_checker import compare_scans
from utils.history_db import get_previous_scan, get_recent_scans, record_scan
from utils.report_gen import save_html_report, save_json_report, save_markdown_report
from utils.scope import RateLimiter, is_excluded, load_entries_from_file
from utils.scoring import calculate_security_score
from utils.validator import validate_and_parse_target

# Shared Rich console for formatted terminal output
console = Console()


def print_banner() -> None:
    """Display the tool title and authorized-use legal warning."""
    banner_content = (
        "[bold cyan]Automated Web Recon & Security Audit Tool[/bold cyan]\n"
        "[bold yellow]Authorized Use Only:[/bold yellow] For educational use and "
        "authorized testing on systems you own or have explicit written permission to test."
    )
    console.print(Panel(banner_content, border_style="cyan", expand=False))


def create_parser() -> argparse.ArgumentParser:
    """Create and configure the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="web-recon",
        description="Automated Web Recon & Security Audit Tool (Authorized & Educational Use Only)",
    )

    parser.add_argument(
        "-t",
        "--target",
        help="Target URL or domain (e.g., example.com or https://example.com:8443)",
    )
    parser.add_argument(
        "-l",
        "--list",
        dest="target_list",
        help="Path to a text file containing target URLs/domains (one per line)",
    )
    parser.add_argument(
        "--exclude",
        dest="exclude_file",
        help="Path to a text file containing out-of-scope hostnames or wildcard patterns",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=5.0,
        help="Maximum outgoing HTTP requests per second (default: 5.0, min: 0.5)",
    )
    parser.add_argument(
        "--mode",
        choices=["quick", "full"],
        default="quick",
        help="Scan mode: 'quick' or 'full' (default: quick)",
    )
    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("OLD_JSON", "NEW_JSON"),
        help="Compare two previous JSON scan reports (placeholder for a later phase)",
    )
    parser.add_argument(
        "--output",
        default="reports/output",
        help="Directory to save generated reports (default: reports/output)",
    )
    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip saving JSON, HTML, and Markdown reports to disk",
    )
    parser.add_argument(
        "--history",
        nargs="?",
        const=10,
        default=None,
        type=int,
        help="Display the last N recorded scans from SQLite history (default: 10)",
    )

    return parser


def print_target_details(parsed: dict, mode: str, output_dir: str) -> None:
    """Print parsed target information neatly using a Rich table."""
    table = Table(title="Parsed Target Details", border_style="green")
    table.add_column("Field", style="bold cyan")
    table.add_column("Value", style="white")

    table.add_row("original", parsed["original"])
    table.add_row("url", parsed["url"])
    table.add_row("scheme", parsed["scheme"])
    table.add_row("hostname", parsed["hostname"])
    table.add_row("port", str(parsed["port"]))
    table.add_row("is_local", str(parsed["is_local"]))
    table.add_row("mode", mode)
    table.add_row("output", output_dir)

    console.print(table)


def print_dns_whois_results(results: dict) -> None:
    """Display DNS records and WHOIS metadata using Rich tables/panels."""
    if results.get("status") == "skipped":
        console.print(
            Panel(
                f"[yellow]Skipped:[/yellow] {results.get('reason', 'N/A')}\n"
                f"[cyan]IP Addresses:[/cyan] {', '.join(results.get('ip_addresses', []))}",
                title="DNS & WHOIS Lookup",
                border_style="yellow",
                expand=False,
            )
        )
        return

    # DNS Records Table
    dns_table = Table(title="DNS Records", border_style="blue")
    dns_table.add_column("Type", style="bold cyan")
    dns_table.add_column("Values", style="white")

    ip_list = results.get("ip_addresses", [])
    dns_table.add_row("Resolved IPs", ", ".join(ip_list) if ip_list else "None")

    for rtype, values in results.get("dns_records", {}).items():
        dns_table.add_row(rtype, "\n".join(values) if values else "[dim]None[/dim]")

    console.print(dns_table)

    # WHOIS Table / Panel
    whois_data = results.get("whois", {})
    if whois_data.get("status") == "skipped":
        console.print(f"[dim][*] WHOIS: {whois_data.get('reason')}[/dim]")
    elif "error" in whois_data:
        console.print(
            Panel(
                f"[yellow]{whois_data['error']}[/yellow]",
                title="WHOIS Lookup",
                border_style="yellow",
                expand=False,
            )
        )
    else:
        whois_table = Table(title="WHOIS Information", border_style="magenta")
        whois_table.add_column("Field", style="bold cyan")
        whois_table.add_column("Value", style="white")
        whois_table.add_row("Registrar", str(whois_data.get("registrar", "N/A")))
        whois_table.add_row("Creation Date", str(whois_data.get("creation_date", "N/A")))
        whois_table.add_row("Expiration Date", str(whois_data.get("expiration_date", "N/A")))
        age = whois_data.get("domain_age_days")
        whois_table.add_row("Domain Age (days)", str(age) if age is not None else "N/A")
        console.print(whois_table)


def print_ssl_results(results: dict) -> None:
    """Display SSL/TLS certificate audit results using Rich tables/panels."""
    status = results.get("status")

    if status == "skipped":
        console.print(
            Panel(
                f"[yellow]Skipped:[/yellow] {results.get('reason', 'N/A')}",
                title="SSL/TLS Certificate Audit",
                border_style="yellow",
                expand=False,
            )
        )
        return

    if status == "error":
        console.print(
            Panel(
                f"[bold red]Error:[/bold red] {results.get('error', 'Unknown SSL error')}\n"
                f"[cyan]Has SSL:[/cyan] {results.get('has_ssl')}\n"
                f"[cyan]Port Checked:[/cyan] {results.get('port_checked')}",
                title="SSL/TLS Certificate Audit",
                border_style="red",
                expand=False,
            )
        )
        return

    ssl_table = Table(title="SSL/TLS Certificate Audit", border_style="green")
    ssl_table.add_column("Field", style="bold cyan")
    ssl_table.add_column("Value", style="white")

    ssl_table.add_row("Has SSL", str(results.get("has_ssl")))
    ssl_table.add_row("Port Checked", str(results.get("port_checked")))
    ssl_table.add_row("TLS Version", str(results.get("tls_version", "N/A")))
    ssl_table.add_row("Issuer", str(results.get("issuer", "N/A")))
    ssl_table.add_row("Subject", str(results.get("subject", "N/A")))
    ssl_table.add_row("Valid From", str(results.get("valid_from", "N/A")))
    ssl_table.add_row("Valid Until", str(results.get("valid_until", "N/A")))
    ssl_table.add_row("Days Remaining", str(results.get("days_remaining", "N/A")))
    ssl_table.add_row("Is Expired", str(results.get("is_expired")))
    ssl_table.add_row("Expiring Soon (<30d)", str(results.get("expiring_soon")))

    console.print(ssl_table)


def print_subdomain_results(results: dict) -> None:
    """Display passive subdomain discovery results using Rich tables/panels."""
    status = results.get("status")

    if status == "skipped":
        console.print(
            Panel(
                f"[yellow]Skipped:[/yellow] {results.get('reason', 'N/A')}",
                title="Passive Subdomain Discovery (crt.sh)",
                border_style="yellow",
                expand=False,
            )
        )
        return

    if status == "error":
        console.print(
            Panel(
                f"[bold red]Error:[/bold red] {results.get('error', 'Unknown error')}",
                title="Passive Subdomain Discovery (crt.sh)",
                border_style="red",
                expand=False,
            )
        )
        return

    total_found = results.get("total_found", 0)
    subdomains = results.get("subdomains", [])
    truncated = results.get("truncated", False)

    if total_found == 0:
        console.print(
            Panel(
                "[dim]No subdomains found in Certificate Transparency logs.[/dim]",
                title="Passive Subdomain Discovery (crt.sh)",
                border_style="blue",
                expand=False,
            )
        )
        return

    title = f"Passive Subdomain Discovery (crt.sh) - {total_found} found"
    if truncated:
        title += f" (showing first {len(subdomains)})"

    sub_table = Table(title=title, border_style="cyan")
    sub_table.add_column("#", style="dim", justify="right")
    sub_table.add_column("Subdomain / Hostname", style="white")

    for index, sub in enumerate(subdomains, start=1):
        sub_table.add_row(str(index), sub)

    console.print(sub_table)


def print_port_scan_results(results: dict) -> None:
    """Display TCP port scan results neatly using Rich tables/panels."""
    if results.get("status") == "error":
        console.print(
            Panel(
                f"[bold red]Error:[/bold red] {results.get('error', 'Unknown error')}",
                title="TCP Port Scan",
                border_style="red",
                expand=False,
            )
        )
        return

    open_ports = results.get("open_ports", [])
    scanned_count = results.get("scanned_count", 0)
    duration = results.get("duration_seconds", 0)
    risky_count = results.get("risky_ports_count", 0)

    if not open_ports:
        console.print(
            Panel(
                f"[dim]No open ports detected.[/dim]\n"
                f"Scanned: {scanned_count} ports in {duration}s",
                title="TCP Port Scan",
                border_style="blue",
                expand=False,
            )
        )
        return

    title = (
        f"TCP Port Scan ({scanned_count} scanned in {duration}s | "
        f"{len(open_ports)} open | {risky_count} risky)"
    )
    table = Table(title=title, border_style="cyan")
    table.add_column("Port", style="bold cyan", justify="right")
    table.add_column("Service", style="white")
    table.add_column("Risk", style="bold")
    table.add_column("Banner", style="dim")
    table.add_column("Note", style="white")

    risk_colors = {"High": "red", "Medium": "yellow", "Info": "green"}

    for item in open_ports:
        risk = item.get("risk", "Info")
        color = risk_colors.get(risk, "white")
        table.add_row(
            str(item["port"]),
            item.get("service", "Unknown"),
            f"[{color}]{risk}[/{color}]",
            item.get("banner", "N/A"),
            item.get("note", ""),
        )

    console.print(table)


def print_http_audit_results(results: dict) -> None:
    """Display HTTP security headers, tech stack, and cookie findings with Rich."""
    if results.get("status") == "error":
        console.print(
            Panel(
                f"[bold red]Error:[/bold red] {results.get('error', 'Unknown error')}",
                title="HTTP Security Headers & Tech Audit",
                border_style="red",
                expand=False,
            )
        )
        return

    # 1. Core OWASP Security Headers table
    title = (
        f"HTTP Security Headers "
        f"(HTTP {results.get('status_code')} | {results.get('final_url')})"
    )
    hdr_table = Table(title=title, border_style="cyan")
    hdr_table.add_column("Header", style="bold cyan")
    hdr_table.add_column("Present", justify="center")
    hdr_table.add_column("Severity", style="bold")
    hdr_table.add_column("Value / Remediation", style="white")

    severity_colors = {
        "OK": "green",
        "Info": "blue",
        "Low": "yellow",
        "Medium": "red",
    }

    for header_name, info in results.get("security_headers", {}).items():
        present = info.get("present", False)
        severity = info.get("severity", "Info")
        color = severity_colors.get(severity, "white")
        detail = info.get("value") if present else info.get("remediation", "")
        hdr_table.add_row(
            header_name,
            "[green]Yes[/green]" if present else "[red]No[/red]",
            f"[{color}]{severity}[/{color}]",
            detail,
        )

    console.print(hdr_table)

    # 2. Tech-Stack / Info Disclosure table
    tech_stack = results.get("tech_stack", {})
    if tech_stack:
        tech_table = Table(title="Tech-Stack / Info Disclosure Headers", border_style="magenta")
        tech_table.add_column("Header", style="bold cyan")
        tech_table.add_column("Value", style="white")
        tech_table.add_column("Version Exposed", justify="center")

        for header_name, info in tech_stack.items():
            exposed = info.get("version_exposed", False)
            tech_table.add_row(
                header_name,
                info.get("value", ""),
                "[yellow]Yes[/yellow]" if exposed else "[green]No[/green]",
            )
        console.print(tech_table)
    else:
        console.print("[dim][*] No tech-stack disclosure headers found.[/dim]")

    # 3. Cookie Security Flags table
    cookies = results.get("cookies", [])
    if cookies:
        cookie_table = Table(title="Cookie Security Flags", border_style="yellow")
        cookie_table.add_column("Cookie Name", style="bold cyan")
        cookie_table.add_column("HttpOnly", justify="center")
        cookie_table.add_column("Secure", justify="center")
        cookie_table.add_column("SameSite", justify="center")
        cookie_table.add_column("Missing Flags", style="yellow")

        for cookie in cookies:
            cookie_table.add_row(
                cookie["name"],
                "[green]Yes[/green]" if cookie["httponly"] else "[red]No[/red]",
                "[green]Yes[/green]" if cookie["secure"] else "[red]No[/red]",
                "[green]Yes[/green]" if cookie["samesite"] else "[red]No[/red]",
                ", ".join(cookie["missing_flags"]) if cookie["missing_flags"] else "None",
            )
        console.print(cookie_table)
    else:
        console.print("[dim][*] No Set-Cookie headers returned.[/dim]")


def print_dir_enum_results(results: dict) -> None:
    """Display directory/path enumeration results neatly using Rich."""
    if results.get("status") == "error":
        console.print(
            Panel(
                f"[bold red]Error:[/bold red] {results.get('error', 'Unknown error')}",
                title="Directory / Path Enumeration",
                border_style="red",
                expand=False,
            )
        )
        return

    checked = results.get("checked_count", 0)
    duration = results.get("duration_seconds", 0)
    soft_404 = results.get("soft_404_detected", False)
    robots_disallow = results.get("robots_disallow", [])
    findings = results.get("findings", [])

    if robots_disallow:
        console.print(
            Panel(
                "\n".join(robots_disallow),
                title="robots.txt Disallow Entries",
                border_style="yellow",
                expand=False,
            )
        )

    if not findings:
        console.print(
            Panel(
                f"[dim]No notable paths found.[/dim]\n"
                f"Checked: {checked} paths in {duration}s | Soft-404 detected: {soft_404}",
                title="Directory / Path Enumeration",
                border_style="blue",
                expand=False,
            )
        )
        return

    title = (
        f"Directory / Path Enumeration "
        f"({checked} checked in {duration}s | {len(findings)} found | Soft-404: {soft_404})"
    )
    dir_table = Table(title=title, border_style="cyan")
    dir_table.add_column("Status", style="bold", justify="right")
    dir_table.add_column("Path", style="bold cyan")
    dir_table.add_column("Length (bytes)", justify="right", style="dim")
    dir_table.add_column("URL", style="white")

    for item in findings:
        code = item["status_code"]
        color = "green" if code == 200 else "yellow" if code in (301, 302) else "red"
        dir_table.add_row(
            f"[{color}]{code}[/{color}]",
            item["path"],
            str(item["content_length"]),
            item["url"],
        )

    console.print(dir_table)


def print_http_deep_audit_results(results: dict) -> None:
    """Display non-destructive deep HTTP/HTTPS configuration audit results."""
    if results.get("status") == "error":
        console.print(
            Panel(
                f"[bold red]Error:[/bold red] {results.get('error', 'Unknown error')}",
                title="Deep HTTP & HTTPS Configuration Audit",
                border_style="red",
                expand=False,
            )
        )
        return

    table = Table(title="Deep HTTP & HTTPS Configuration Audit", border_style="cyan")
    table.add_column("Check", style="bold cyan")
    table.add_column("Result", style="white")
    table.add_column("Details", style="dim")

    # 1. HTTPS Redirect & HSTS Strength
    rh = results.get("redirect_hsts", {})
    if rh.get("redirect_checked"):
        if rh.get("redirects_to_https"):
            redir_status = "[green]Redirects to HTTPS[/green]"
        else:
            redir_status = "[red]No HTTPS Redirect[/red]"
        redir_detail = f"HTTP {rh.get('redirect_status')} -> {rh.get('redirect_location') or 'N/A'}"
    else:
        redir_status = "[yellow]Skipped (local)[/yellow]"
        redir_detail = "Public targets only"

    if rh.get("hsts_present"):
        hsts_detail = f"HSTS max-age={rh.get('hsts_max_age')}s"
        if rh.get("hsts_weak_max_age"):
            hsts_detail += " (Weak < 1y)"
        if rh.get("hsts_include_subdomains"):
            hsts_detail += ", includeSubDomains"
        redir_detail += f" | {hsts_detail}"
    table.add_row("HTTPS Redirect & HSTS", redir_status, redir_detail)

    # 2. Weak CSP
    csp = results.get("csp", {})
    if not csp.get("present"):
        table.add_row("Weak CSP Check", "[yellow]Not Present[/yellow]", "No CSP header to parse")
    elif csp.get("findings"):
        issues = "; ".join(f["issue"] for f in csp["findings"])
        table.add_row("Weak CSP Check", f"[yellow]{len(csp['findings'])} issue(s)[/yellow]", issues)
    else:
        table.add_row("Weak CSP Check", "[green]Strong / No issues[/green]", "No weak patterns found")

    # 3. CORS Check
    cors = results.get("cors", {})
    if cors.get("status") == "error":
        table.add_row("CORS Check", "[red]Error[/red]", cors.get("error", ""))
    else:
        sev = cors.get("severity", "OK")
        color = "red" if sev == "High" else "yellow" if sev == "Medium" else "green"
        table.add_row(
            "CORS Check",
            f"[{color}]{sev}[/{color}]",
            f"{cors.get('issue')} (ACAO={cors.get('acao')}, ACAC={cors.get('acac')})",
        )

    # 4. HTTP Methods (OPTIONS)
    methods = results.get("methods", {})
    if methods.get("status") == "error":
        table.add_row("Allowed Methods", "[red]Error[/red]", methods.get("error", ""))
    else:
        allowed = ", ".join(methods.get("allowed_methods", [])) or "Not advertised"
        risky = methods.get("risky_methods", [])
        status_text = (
            f"[red]Risky: {', '.join(risky)}[/red]" if risky else "[green]OK[/green]"
        )
        table.add_row("Allowed Methods (OPTIONS)", status_text, allowed)

    # 5. Passive WAF / CDN
    waf_cdn = results.get("waf_cdn", [])
    table.add_row(
        "Passive WAF / CDN",
        "[green]" + ", ".join(waf_cdn) + "[/green]" if waf_cdn else "[dim]None detected[/dim]",
        "From response headers & cookies",
    )

    console.print(table)


def print_score_results(score_summary: dict) -> None:
    """Display the overall Security Score, Grade, and Deductions table."""
    score = score_summary["score"]
    grade = score_summary["grade"]
    risk_level = score_summary["risk_level"]
    total_issues = score_summary["total_issues"]
    incomplete = score_summary.get("incomplete", False)

    if incomplete or score is None:
        reason = score_summary.get(
            "incomplete_reason", "Primary HTTP header audit failed; score cannot be certified."
        )
        panel_text = (
            "[bold yellow]Score: N/A (Incomplete)   |   Grade: Incomplete   |   "
            "Risk Level: Unknown[/bold yellow]\n"
            f"[yellow]Reason:[/yellow] {reason}\n"
            f"Issues Recorded from Other Modules: [bold]{total_issues}[/bold]"
        )
        console.print(
            Panel(panel_text, title="Security Score & Risk Grade", border_style="yellow", expand=False)
        )
    else:
        grade_color = {
            "A": "green",
            "B": "bright_green",
            "C": "yellow",
            "D": "dark_orange",
            "F": "red",
        }.get(grade, "white")

        panel_text = (
            f"[bold {grade_color}]Score: {score}/100   |   Grade: {grade}   |   "
            f"Risk Level: {risk_level}[/bold {grade_color}]\n"
            f"Total Issues Deducted: [bold]{total_issues}[/bold]"
        )
        console.print(
            Panel(panel_text, title="Security Score & Risk Grade", border_style=grade_color, expand=False)
        )

    deductions = score_summary.get("deductions", [])
    if not deductions:
        if not incomplete:
            console.print("[green][+] No security deductions recorded.[/green]")
        return

    table = Table(title="Score Deductions & Remediation", border_style="yellow")
    table.add_column("Category", style="bold cyan")
    table.add_column("Issue", style="white")
    table.add_column("Severity", style="bold")
    table.add_column("Penalty", justify="right", style="red")
    table.add_column("Remediation", style="dim")

    sev_colors = {"High": "red", "Medium": "yellow", "Low": "blue"}
    for item in deductions:
        sev = item["severity"]
        color = sev_colors.get(sev, "white")
        table.add_row(
            item["category"],
            item["issue"],
            f"[{color}]{sev}[/{color}]",
            f"-{item['penalty']}",
            item["remediation"],
        )

    console.print(table)


def print_diff_results(diff: dict) -> None:
    """Display scan comparison results cleanly using Rich."""
    old_score = diff["old_score"]
    new_score = diff["new_score"]
    delta = diff["score_delta"]

    old_score_str = "N/A" if old_score is None else str(old_score)
    new_score_str = "N/A" if new_score is None else str(new_score)

    if delta is None:
        delta_part = "[yellow]N/A (incomplete scan)[/yellow]"
    else:
        delta_str = f"+{delta}" if delta > 0 else str(delta)
        delta_color = "green" if delta > 0 else "red" if delta < 0 else "yellow"
        delta_part = f"[{delta_color}]{delta_str}[/{delta_color}]"

    summary = (
        f"[cyan]Old Target:[/cyan] {diff['old_target']}\n"
        f"[cyan]New Target:[/cyan] {diff['new_target']}\n"
        f"[cyan]Score:[/cyan] {old_score_str} -> {new_score_str} ({delta_part})"
    )
    console.print(Panel(summary, title="Scan Diff Summary", border_style="cyan", expand=False))

    table = Table(title="Changes Detected", border_style="blue")
    table.add_column("Category", style="bold cyan")
    table.add_column("Added / Regressed", style="red")
    table.add_column("Removed / Fixed", style="green")

    table.add_row(
        "Open Ports",
        ", ".join(str(p) for p in diff["ports"]["added"]) or "[dim]None[/dim]",
        ", ".join(str(p) for p in diff["ports"]["removed"]) or "[dim]None[/dim]",
    )
    table.add_row(
        "Security Headers",
        ", ".join(diff["headers"]["regressed"]) or "[dim]None[/dim]",
        ", ".join(diff["headers"]["fixed"]) or "[dim]None[/dim]",
    )
    table.add_row(
        "Subdomains",
        ", ".join(diff["subdomains"]["added"]) or "[dim]None[/dim]",
        ", ".join(diff["subdomains"]["removed"]) or "[dim]None[/dim]",
    )
    table.add_row(
        "Directories / Paths",
        ", ".join(diff["directories"]["added"]) or "[dim]None[/dim]",
        ", ".join(diff["directories"]["removed"]) or "[dim]None[/dim]",
    )

    console.print(table)


def print_history_table(rows: list[dict], limit: int) -> None:
    """Display recent scans from SQLite history in a Rich table."""
    if not rows:
        console.print(
            Panel(
                "[dim]No scan history recorded yet.[/dim]",
                title="Scan History",
                border_style="blue",
                expand=False,
            )
        )
        return

    table = Table(title=f"Recent Scan History (last {limit})", border_style="cyan")
    table.add_column("ID", justify="right", style="dim")
    table.add_column("Timestamp", style="white")
    table.add_column("Target", style="bold cyan")
    table.add_column("Mode", justify="center")
    table.add_column("Score", justify="right")
    table.add_column("Grade", justify="center")
    table.add_column("Risk", justify="center")
    table.add_column("Open Ports", justify="right")

    for row in rows:
        score_val = "N/A" if row.get("score") is None else str(row.get("score"))
        table.add_row(
            str(row.get("id")),
            str(row.get("timestamp", "")),
            str(row.get("target_url", "")),
            str(row.get("mode", "")),
            score_val,
            str(row.get("grade", "")),
            str(row.get("risk_level", "")),
            str(row.get("open_ports_count", 0)),
        )

    console.print(table)


def print_multi_target_summary(rows: list[dict]) -> None:
    """Display the final Multi-Target Audit Summary Table using Rich."""
    table = Table(title="Multi-Target Audit Summary", border_style="cyan")
    table.add_column("Target", style="bold cyan")
    table.add_column("Status", style="bold")
    table.add_column("Score", justify="right")
    table.add_column("Grade", justify="center")
    table.add_column("Risk Level", justify="center")
    table.add_column("HTML Report Path", style="dim")

    status_colors = {
        "Scanned": "green",
        "Excluded": "yellow",
        "Invalid": "red",
    }

    for row in rows:
        status = row["status"]
        color = status_colors.get(status, "white")
        table.add_row(
            row["target"],
            f"[{color}]{status}[/{color}]",
            str(row["score"]),
            str(row["grade"]),
            str(row["risk_level"]),
            str(row["html_report"]),
        )

    console.print(table)


def run_single_target_scan(
    parsed_target: dict,
    mode: str,
    output_dir: str,
    no_report: bool,
    rate_limiter: RateLimiter,
) -> dict:
    """Run the full recon, audit, scoring, and reporting pipeline for one target."""
    print_target_details(parsed_target, mode=mode, output_dir=output_dir)

    console.print("\n[bold cyan][*] Running DNS & WHOIS lookup...[/bold cyan]")
    dns_whois_results = run_dns_whois(parsed_target, mode=mode)
    print_dns_whois_results(dns_whois_results)

    console.print("\n[bold cyan][*] Running SSL/TLS certificate audit...[/bold cyan]")
    ssl_results = run_ssl_check(parsed_target, timeout=4)
    print_ssl_results(ssl_results)

    console.print("\n[bold cyan][*] Running passive subdomain discovery...[/bold cyan]")
    subdomain_results = run_subdomain_enum(parsed_target, mode=mode)
    print_subdomain_results(subdomain_results)

    console.print("\n[bold cyan][*] Running TCP port scan...[/bold cyan]")
    port_results = run_port_scan(parsed_target, mode=mode)
    print_port_scan_results(port_results)

    console.print("\n[bold cyan][*] Running HTTP security header audit...[/bold cyan]")
    http_results = run_http_audit(parsed_target, rate_limiter=rate_limiter)
    print_http_audit_results(http_results)

    console.print("\n[bold cyan][*] Running deep HTTP & HTTPS configuration audit...[/bold cyan]")
    http_deep_results = run_http_deep_audit(parsed_target, rate_limiter=rate_limiter)
    print_http_deep_audit_results(http_deep_results)

    console.print("\n[bold cyan][*] Running directory/path enumeration...[/bold cyan]")
    if http_results.get("status") == "error":
        dir_results = {
            "status": "skipped",
            "reason": "Skipped because target HTTP service was unreachable",
            "checked_count": 0,
            "duration_seconds": 0.0,
            "soft_404_detected": False,
            "robots_disallow": [],
            "findings": [],
        }
        console.print(
            Panel(
                f"[yellow]Skipped:[/yellow] {dir_results['reason']}",
                title="Directory / Path Enumeration",
                border_style="yellow",
                expand=False,
            )
        )
    else:
        dir_results = run_dir_enum(parsed_target, mode=mode, rate_limiter=rate_limiter)
        print_dir_enum_results(dir_results)

    scan_results = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": parsed_target,
        "mode": mode,
        "dns_whois": dns_whois_results,
        "ssl_check": ssl_results,
        "subdomains": subdomain_results,
        "port_scan": port_results,
        "http_audit": http_results,
        "http_deep_audit": http_deep_results,
        "dir_enum": dir_results,
    }

    console.print("\n[bold cyan][*] Calculating security score...[/bold cyan]")
    score_summary = calculate_security_score(scan_results)
    scan_results["score_summary"] = score_summary
    print_score_results(score_summary)

    json_path = None
    html_path = None
    md_path = None
    if not no_report:
        prev_scan = get_previous_scan(parsed_target["hostname"])
        if prev_scan is not None:
            prev_score = prev_scan.get("score")
            curr_score = score_summary.get("score")
            if isinstance(prev_score, int) and isinstance(curr_score, int):
                delta = curr_score - prev_score
                delta_str = f"+{delta}" if delta > 0 else str(delta)
                console.print(
                    f"[cyan][*][/cyan] Score trend vs last scan: "
                    f"[bold]{prev_score} -> {curr_score} ({delta_str})[/bold]"
                )
            else:
                console.print(
                    f"[cyan][*][/cyan] Previous scan recorded: "
                    f"Score {prev_score if prev_score is not None else 'N/A'} "
                    f"({prev_scan.get('grade', 'N/A')})"
                )

        json_path = save_json_report(scan_results, output_dir)
        html_path = save_html_report(scan_results, output_dir)
        md_path = save_markdown_report(scan_results, output_dir)

        record_scan(
            scan_results,
            {"json_path": json_path, "html_path": html_path, "md_path": md_path},
        )

        console.print(
            Panel(
                f"[green]JSON Report:[/green] [bold]{json_path}[/bold]\n"
                f"[green]HTML Report:[/green] [bold]{html_path}[/bold]\n"
                f"[green]Markdown Report:[/green] [bold]{md_path}[/bold]",
                title="Reports Saved",
                border_style="green",
                expand=False,
            )
        )
    else:
        console.print("[dim][*] Report export skipped (--no-report).[/dim]")

    return {
        "score": "N/A" if score_summary["score"] is None else score_summary["score"],
        "grade": score_summary["grade"],
        "risk_level": score_summary["risk_level"],
        "json_report": json_path or "Skipped",
        "html_report": html_path or "Skipped",
        "md_report": md_path or "Skipped",
    }


def main() -> int:
    """Main CLI execution flow supporting single-target, batch list, and compare modes."""
    print_banner()

    parser = create_parser()
    args = parser.parse_args()

    # Display SQLite scan history and exit (--history [N])
    if args.history is not None:
        limit = max(1, args.history)
        rows = get_recent_scans(limit=limit)
        print_history_table(rows, limit=limit)
        return 0

    # Require at least one of --target, --list, --compare, or --history
    if not args.target and not args.target_list and not args.compare:
        console.print(
            "[bold red][ERROR][/bold red] You must provide at least one of "
            "[bold]-t/--target[/bold], [bold]-l/--list[/bold], "
            "[bold]--compare OLD_JSON NEW_JSON[/bold], or [bold]--history [N][/bold]."
        )
        parser.print_help()
        return 1

    # Load exclusion rules if --exclude was provided
    exclusions: list[str] = []
    if args.exclude_file:
        try:
            exclusions = load_entries_from_file(args.exclude_file)
            console.print(
                f"[cyan][*][/cyan] Loaded [bold]{len(exclusions)}[/bold] exclusion rule(s) "
                f"from [bold]{args.exclude_file}[/bold]."
            )
        except FileNotFoundError as exc:
            console.print(f"[bold red][ERROR][/bold red] {exc}")
            return 1

    # Shared thread-safe HTTP rate limiter
    rate_limiter = RateLimiter(requests_per_second=args.rate_limit)

    # Scan comparison mode (--compare OLD_JSON NEW_JSON)
    if args.compare:
        old_json, new_json = args.compare
        try:
            diff_results = compare_scans(old_json, new_json)
            print_diff_results(diff_results)
        except (FileNotFoundError, ValueError) as exc:
            console.print(f"[bold red][ERROR][/bold red] {exc}")
            return 1
        if not args.target and not args.target_list:
            return 0

    # Batch multi-target mode (--list FILE)
    if args.target_list:
        try:
            raw_targets = load_entries_from_file(args.target_list)
        except FileNotFoundError as exc:
            console.print(f"[bold red][ERROR][/bold red] {exc}")
            return 1

        if not raw_targets:
            console.print("[yellow][!][/yellow] No valid entries found in target list file.")
            return 0

        summary_rows: list[dict] = []

        for raw_target in raw_targets:
            console.print(f"\n[bold magenta]=== Target: {raw_target} ===[/bold magenta]")
            try:
                parsed_target = validate_and_parse_target(raw_target)
            except ValueError as exc:
                console.print(f"[bold red][INVALID][/bold red] {exc}")
                summary_rows.append(
                    {
                        "target": raw_target,
                        "status": "Invalid",
                        "score": "-",
                        "grade": "-",
                        "risk_level": "-",
                        "html_report": "-",
                    }
                )
                continue

            # Scope check MUST happen before any network request
            if is_excluded(parsed_target["hostname"], exclusions):
                console.print(
                    f"[yellow][!][/yellow] Skipped (Out of Scope): "
                    f"[bold]{parsed_target['hostname']}[/bold]"
                )
                summary_rows.append(
                    {
                        "target": parsed_target["url"],
                        "status": "Excluded",
                        "score": "-",
                        "grade": "-",
                        "risk_level": "-",
                        "html_report": "-",
                    }
                )
                continue

            try:
                outcome = run_single_target_scan(
                    parsed_target=parsed_target,
                    mode=args.mode,
                    output_dir=args.output,
                    no_report=args.no_report,
                    rate_limiter=rate_limiter,
                )
                summary_rows.append(
                    {
                        "target": parsed_target["url"],
                        "status": "Scanned",
                        "score": outcome["score"],
                        "grade": outcome["grade"],
                        "risk_level": outcome["risk_level"],
                        "html_report": outcome["html_report"],
                    }
                )
            except (OSError, FileNotFoundError) as exc:
                console.print(f"[bold red][ERROR][/bold red] Failed to save reports: {exc}")
                summary_rows.append(
                    {
                        "target": parsed_target["url"],
                        "status": "Invalid",
                        "score": "-",
                        "grade": "-",
                        "risk_level": "-",
                        "html_report": "Error",
                    }
                )

        console.print()
        print_multi_target_summary(summary_rows)
        console.print("\n[green][+][/green] Batch scan complete.")
        return 0

    # Single-target mode (-t / --target)
    try:
        parsed_target = validate_and_parse_target(args.target)
    except ValueError as exc:
        console.print(f"[bold red][ERROR][/bold red] {exc}")
        return 1

    if is_excluded(parsed_target["hostname"], exclusions):
        console.print(
            f"[yellow][!][/yellow] Skipped (Out of Scope): "
            f"[bold]{parsed_target['hostname']}[/bold]"
        )
        return 0

    try:
        run_single_target_scan(
            parsed_target=parsed_target,
            mode=args.mode,
            output_dir=args.output,
            no_report=args.no_report,
            rate_limiter=rate_limiter,
        )
    except (OSError, FileNotFoundError) as exc:
        console.print(f"[bold red][ERROR][/bold red] Failed to save reports: {exc}")
        return 1

    console.print("\n[green][+][/green] Scan complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
