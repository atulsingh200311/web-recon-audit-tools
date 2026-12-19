"""
utils/history_db.py

Lightweight local SQLite scan history manager using Python's built-in `sqlite3`.
Stores scan summaries and report paths so users can track security score trends
across repeated audits without installing any external database libraries.
"""

from contextlib import closing
import os
import sqlite3

DEFAULT_DB_PATH = "reports/recon_history.db"


def _connect(db_path: str) -> sqlite3.Connection:
    """Ensure parent directory exists and open a SQLite connection with Row factory."""
    parent = os.path.dirname(db_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str = DEFAULT_DB_PATH) -> None:
    """Create the `scans` history table if it does not already exist."""
    with closing(_connect(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                target_url TEXT,
                hostname TEXT,
                mode TEXT,
                score INTEGER,
                grade TEXT,
                risk_level TEXT,
                incomplete INTEGER,
                open_ports_count INTEGER,
                total_issues INTEGER,
                json_path TEXT,
                html_path TEXT,
                md_path TEXT
            )
            """
        )
        conn.commit()


def record_scan(
    scan_results: dict,
    report_paths: dict,
    db_path: str = DEFAULT_DB_PATH,
) -> int:
    """
    Insert a completed scan summary into SQLite and return the new row ID.
    """
    init_db(db_path)

    target = scan_results.get("target", {})
    score_data = scan_results.get("score_summary", {})
    open_ports = scan_results.get("port_scan", {}).get("open_ports", [])

    row_values = (
        scan_results.get("timestamp", ""),
        target.get("url", ""),
        target.get("hostname", ""),
        scan_results.get("mode", ""),
        score_data.get("score"),
        score_data.get("grade", "Incomplete"),
        score_data.get("risk_level", "Unknown"),
        1 if score_data.get("incomplete") else 0,
        len(open_ports),
        score_data.get("total_issues", 0),
        report_paths.get("json_path"),
        report_paths.get("html_path"),
        report_paths.get("md_path"),
    )

    with closing(_connect(db_path)) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                timestamp, target_url, hostname, mode, score, grade, risk_level,
                incomplete, open_ports_count, total_issues, json_path, html_path, md_path
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            row_values,
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_recent_scans(
    limit: int = 10,
    hostname: str | None = None,
    db_path: str = DEFAULT_DB_PATH,
) -> list[dict]:
    """Return the most recent scans ordered newest-first."""
    init_db(db_path)

    with closing(_connect(db_path)) as conn:
        if hostname:
            rows = conn.execute(
                """
                SELECT * FROM scans
                WHERE LOWER(hostname) = LOWER(?)
                ORDER BY id DESC
                LIMIT ?
                """,
                (hostname, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM scans
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

    return [dict(row) for row in rows]


def get_previous_scan(
    hostname: str,
    db_path: str = DEFAULT_DB_PATH,
) -> dict | None:
    """
    Return the most recent previously recorded scan for hostname,
    or None if no prior scan exists.
    """
    recent = get_recent_scans(limit=1, hostname=hostname, db_path=db_path)
    return recent[0] if recent else None
