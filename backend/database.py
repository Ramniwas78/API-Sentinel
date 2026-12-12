"""SQLite persistence layer for API-Sentinel."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "sentinel.db"

DEFAULT_SETTINGS = {
    "enforcement_mode": "monitor",
    "rate_limit_rpm": "15",
    "pii_masking_enabled": "true",
    "blocked_users": "[]",
    "blocked_paths": "[]",
    "localhost_only": "true",
}


def get_connection(db_path: Path | str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory and foreign keys enabled."""
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Create all SQLite tables and default settings if they do not exist."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS traffic_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                method TEXT NOT NULL,
                raw_path TEXT NOT NULL,
                normalized_path TEXT NOT NULL,
                query TEXT DEFAULT '',
                caller_id TEXT NOT NULL,
                caller_role TEXT NOT NULL,
                object_type TEXT,
                object_id TEXT,
                status_code INTEGER NOT NULL,
                request_headers_json TEXT NOT NULL,
                request_body_json TEXT,
                response_body_json TEXT,
                pii_redacted_count INTEGER DEFAULT 0,
                sidecar_overhead_ms REAL DEFAULT 0.0,
                upstream_latency_ms REAL DEFAULT 0.0,
                blocked INTEGER DEFAULT 0,
                block_reason TEXT
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                traffic_log_id INTEGER,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                owasp_category TEXT NOT NULL,
                caller_id TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                object_id TEXT,
                risk_score INTEGER NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT DEFAULT 'OPEN',
                evidence_json TEXT NOT NULL,
                FOREIGN KEY (traffic_log_id) REFERENCES traffic_logs(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS endpoints_inventory (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                method TEXT NOT NULL,
                normalized_path TEXT NOT NULL,
                classification TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                hit_count INTEGER DEFAULT 1,
                inferred_schema_json TEXT NOT NULL,
                risk_level TEXT DEFAULT 'LOW',
                UNIQUE(method, normalized_path)
            );

            CREATE TABLE IF NOT EXISTS user_object_map (
                caller_id TEXT NOT NULL,
                object_type TEXT NOT NULL,
                object_id TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                access_count INTEGER DEFAULT 1,
                PRIMARY KEY (caller_id, object_type, object_id)
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        for key, value in DEFAULT_SETTINGS.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (key, value),
            )
        conn.commit()


def get_setting(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def get_all_settings(conn: sqlite3.Connection) -> dict[str, Any]:
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    raw = {r["key"]: r["value"] for r in rows}
    return {
        "enforcement_mode": raw.get("enforcement_mode", "monitor"),
        "rate_limit_rpm": int(raw.get("rate_limit_rpm", "15")),
        "pii_masking_enabled": raw.get("pii_masking_enabled", "true").lower() == "true",
        "blocked_users": json.loads(raw.get("blocked_users", "[]")),
        "blocked_paths": json.loads(raw.get("blocked_paths", "[]")),
        "localhost_only": raw.get("localhost_only", "true").lower() == "true",
    }
