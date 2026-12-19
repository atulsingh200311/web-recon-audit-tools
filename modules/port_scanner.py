"""
modules/port_scanner.py

Multithreaded TCP port scanner with lightweight banner grabbing and basic
risk tagging using Python's built-in `socket` and `concurrent.futures` modules.
"""

import concurrent.futures
import socket
import time

# Default port lists for quick and full scan modes
QUICK_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 8080, 8443]
FULL_PORTS = QUICK_PORTS + [
    20,
    135,
    139,
    445,
    587,
    993,
    995,
    1433,
    1521,
    3389,
    5432,
    5900,
    6379,
    8000,
    8888,
    27017,
]

# HTTP ports where we send a minimal HEAD request to grab status/Server header
HTTP_PORTS = {80, 8000, 8080, 8888}

# Common service names for readable reporting
SERVICE_NAMES = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS-SSN",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle DB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt",
    27017: "MongoDB",
}

# Risk ratings and short explanatory notes for commonly exposed services
PORT_RISK_MAP = {
    21: ("High", "Cleartext FTP service; credentials may be exposed in transit."),
    23: ("High", "Cleartext Telnet service; use SSH instead."),
    445: ("High", "SMB exposed; verify firewall rules and restrict public access."),
    3389: ("High", "RDP exposed; restrict access via VPN or allowlist."),
    6379: ("High", "Redis exposed; ensure authentication and private network binding."),
    27017: ("High", "MongoDB exposed; ensure authentication and private network binding."),
    22: ("Medium", "SSH exposed; confirm key-based auth and strong configuration."),
    25: ("Medium", "SMTP exposed; verify relay restrictions and TLS support."),
    135: ("Medium", "RPC/NetBIOS port exposed; typically restricted to internal networks."),
    139: ("Medium", "NetBIOS port exposed; typically restricted to internal networks."),
    1433: ("Medium", "MSSQL exposed; avoid exposing databases directly to the internet."),
    3306: ("Medium", "MySQL exposed; avoid exposing databases directly to the internet."),
    5432: ("Medium", "PostgreSQL exposed; avoid exposing databases directly to the internet."),
    5900: ("Medium", "VNC exposed; restrict access and require strong authentication."),
}


def _get_service_name(port: int) -> str:
    """Return a friendly service name using our lookup dict or socket fallback."""
    if port in SERVICE_NAMES:
        return SERVICE_NAMES[port]
    try:
        return socket.getservbyport(port, "tcp").upper()
    except OSError:
        return "Unknown"


def _get_risk_info(port: int) -> tuple[str, str]:
    """Return (risk_level, short_note) for a given TCP port."""
    if port in PORT_RISK_MAP:
        return PORT_RISK_MAP[port]
    if port in (80, 443, 8000, 8080, 8443):
        return ("Info", "Standard web service port.")
    return ("Info", "Review whether this service needs to be reachable.")


def _grab_banner(target_ip: str, hostname: str, port: int, timeout: float) -> str:
    """
    Perform lightweight banner grabbing on an already-known open TCP port.
    Returns a clean single-line summary string, or '' if no banner is returned.
    """
    try:
        with socket.create_connection((target_ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)

            if port in HTTP_PORTS:
                # Send a minimal HEAD request so the server responds with headers only
                request = f"HEAD / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n"
                sock.sendall(request.encode("ascii", errors="ignore"))
                raw = sock.recv(512).decode("utf-8", errors="ignore")
                if not raw:
                    return ""

                lines = [line.strip() for line in raw.splitlines() if line.strip()]
                status_line = lines[0] if lines else ""
                server_header = ""
                for line in lines[1:]:
                    if line.lower().startswith("server:"):
                        server_header = line
                        break

                if status_line and server_header:
                    return f"{status_line} | {server_header}"
                return status_line or server_header

            # Non-HTTP ports: passively read up to 512 bytes if server sends a greeting
            raw = sock.recv(512).decode("utf-8", errors="ignore").strip()
            if not raw:
                return ""
            return raw.splitlines()[0][:120]

    except (socket.timeout, TimeoutError, OSError):
        return ""


def _scan_single_port(target_ip: str, hostname: str, port: int, timeout: float) -> dict | None:
    """
    Check if a single TCP port is open using connect_ex().
    Returns a result dictionary if open, or None if closed/filtered.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((target_ip, port)) != 0:
                return None
    except OSError:
        return None

    service = _get_service_name(port)
    risk, note = _get_risk_info(port)
    banner = _grab_banner(target_ip, hostname, port, timeout)

    return {
        "port": port,
        "service": service,
        "risk": risk,
        "note": note,
        "banner": banner or "N/A",
    }


def run_port_scan(
    target_info: dict,
    mode: str = "quick",
    timeout: float = 1.5,
    max_workers: int = 20,
) -> dict:
    """
    Run a multithreaded TCP connect scan against the target hostname.

    Args:
        target_info (dict): Output dict from utils.validator.validate_and_parse_target().
        mode (str): 'quick' (12 common ports) or 'full' (28 common ports).
        timeout (float): Per-socket timeout in seconds (default: 1.5).
        max_workers (int): Maximum concurrent worker threads (default: 20).

    Returns:
        dict with status, scanned_count, duration_seconds, risky_ports_count,
        and open_ports (sorted ascending by port number).
    """
    hostname = target_info["hostname"]
    target_port = target_info.get("port")

    # Select port list based on mode and deduplicate
    base_ports = list(FULL_PORTS) if mode == "full" else list(QUICK_PORTS)
    if isinstance(target_port, int) and target_port not in base_ports:
        base_ports.append(target_port)

    ports_to_scan = sorted(set(base_ports))
    start_time = time.perf_counter()

    # Resolve target hostname first so we fail cleanly if DNS is unreachable
    try:
        resolved_ip = socket.gethostbyname(hostname)
    except (socket.gaierror, OSError) as exc:
        return {
            "status": "error",
            "error": f"Could not resolve hostname '{hostname}': {exc}",
            "scanned_count": 0,
            "duration_seconds": round(time.perf_counter() - start_time, 2),
            "risky_ports_count": 0,
            "open_ports": [],
        }

    open_ports: list[dict] = []

    # Run TCP connect checks concurrently using ThreadPoolExecutor
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(_scan_single_port, resolved_ip, hostname, port, timeout): port
            for port in ports_to_scan
        }
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result is not None:
                open_ports.append(result)

    # Sort open ports ascending for clean, predictable output
    open_ports.sort(key=lambda item: item["port"])

    # Count High and Medium risk open ports
    risky_ports_count = sum(1 for item in open_ports if item["risk"] in ("High", "Medium"))
    duration = round(time.perf_counter() - start_time, 2)

    return {
        "status": "completed",
        "scanned_count": len(ports_to_scan),
        "duration_seconds": duration,
        "risky_ports_count": risky_ports_count,
        "open_ports": open_ports,
    }
