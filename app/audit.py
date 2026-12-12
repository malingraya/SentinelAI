"""SQLite Audit Logging for SentinelAI."""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "audit.db"


def _connect(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    """Create the audit_logs table if it does not exist."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                user_role TEXT NOT NULL,
                prompt TEXT NOT NULL,
                requested_tool TEXT NOT NULL,
                decision TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                reason TEXT NOT NULL,
                redactions_applied TEXT NOT NULL
            )
            """
        )
        conn.commit()


def log_event(
    user_role: str,
    prompt: str,
    requested_tool: str,
    decision: str,
    risk_score: int,
    reason: str,
    redactions_applied: list[str],
    db_path: Path = DEFAULT_DB_PATH,
) -> str:
    """Insert a security decision record into SQLite and return its UTC timestamp."""
    init_db(db_path)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    redactions_str = ", ".join(redactions_applied) if redactions_applied else "None"

    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (
                timestamp, user_role, prompt, requested_tool,
                decision, risk_score, reason, redactions_applied
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                user_role,
                prompt,
                requested_tool,
                decision,
                risk_score,
                reason,
                redactions_str,
            ),
        )
        conn.commit()

    return timestamp


def get_logs(limit: int = 100, db_path: Path = DEFAULT_DB_PATH) -> list[dict]:
    """Fetch recent audit log entries (newest first)."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp, user_role, prompt, requested_tool,
                   decision, risk_score, reason, redactions_applied
            FROM audit_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_stats(db_path: Path = DEFAULT_DB_PATH) -> dict:
    """Return summary counts of total, allowed, and blocked requests."""
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN decision = 'ALLOWED' THEN 1 ELSE 0 END) AS allowed,
                SUM(CASE WHEN decision = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked
            FROM audit_logs
            """
        ).fetchone()

    total = row["total"] or 0
    allowed = row["allowed"] or 0
    blocked = row["blocked"] or 0
    block_rate = round((blocked / total) * 100, 1) if total > 0 else 0.0

    return {
        "total": total,
        "allowed": allowed,
        "blocked": blocked,
        "block_rate": block_rate,
    }
