"""
Module 6: Behavioral Authorization Engine, Bot Detection & Rate Limiting.

Analyzes runtime behavioral patterns per caller:
1. Rate Limiting / Unrestricted Resource Consumption (OWASP API4:2023):
   - Detects bursts exceeding configured `rate_limit_rpm` within a 60s sliding window.
   - Detects automated bot User-Agents performing rapid endpoint polling.
2. Behavioral Authorization Anomalies:
   - Detects rapid object-ID enumeration (touching >= 3 distinct order/billing IDs).
   - Computes dynamic caller Risk Scores (0-100).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import sqlite3
from typing import Any

from backend.database import get_setting
from backend.models import ParsedTrafficRecord
from backend.services.bola_engine import _insert_alert

BOT_UA_MARKERS = ("sentinelloadbot", "sqlmap", "nikto", "masscan", "hydra", "gobuster")


def _parse_iso(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def analyze_behavior_and_rate_limit(
    conn: sqlite3.Connection,
    traffic_log_id: int,
    parsed: ParsedTrafficRecord,
) -> list[dict[str, Any]]:
    """Evaluate rate-limit bursts, bot signatures, and object-enumeration behavior."""
    triggered: list[dict[str, Any]] = []
    now_dt = _parse_iso(parsed.timestamp)
    window_start = (now_dt - timedelta(seconds=60)).isoformat()
    rate_limit_rpm = int(get_setting(conn, "rate_limit_rpm", "15"))

    actor_key = parsed.caller_id
    recent_rows = conn.execute(
        """
        SELECT id, normalized_path, object_id, object_type
        FROM traffic_logs
        WHERE caller_id = ? AND timestamp >= ?
        """,
        (actor_key, window_start),
    ).fetchall()

    recent_count = len(recent_rows)
    user_agent = next(
        (v for k, v in parsed.request_headers.items() if k.lower() == "user-agent"),
        "",
    )
    is_bot_ua = any(marker in user_agent.lower() for marker in BOT_UA_MARKERS)

    # 1. Rate Limit / Bot Burst Check (avoid spamming alert on every single packet above threshold)
    existing_rl = conn.execute(
        """
        SELECT COUNT(*) FROM alerts
        WHERE alert_type = 'RATE_LIMIT' AND caller_id = ? AND timestamp >= ?
        """,
        (actor_key, window_start),
    ).fetchone()[0]

    if (recent_count > rate_limit_rpm or (is_bot_ua and recent_count >= 5)) and existing_rl == 0:
        reason = (
            f"Caller '{actor_key}' exceeded rate threshold ({recent_count} req/min vs limit {rate_limit_rpm})"
            if recent_count > rate_limit_rpm
            else f"Automated bot signature ('{user_agent}') detected with burst of {recent_count} requests."
        )
        triggered.append(
            _insert_alert(
                conn=conn,
                traffic_log_id=traffic_log_id,
                parsed=parsed,
                alert_type="RATE_LIMIT",
                severity="HIGH",
                risk_score=84,
                title="Unrestricted Resource Consumption / Bot Burst",
                description=reason,
                evidence={
                    "caller_id": actor_key,
                    "requests_in_60s": recent_count,
                    "configured_limit_rpm": rate_limit_rpm,
                    "user_agent": user_agent,
                    "bot_ua_detected": is_bot_ua,
                },
            )
        )

    # 2. Behavioral Object Enumeration Check (>= 3 distinct sensitive object IDs in 60s)
    if actor_key != "anonymous" and parsed.caller_role != "admin":
        distinct_objects = {
            r["object_id"]
            for r in recent_rows
            if r["object_id"] and r["object_type"] in {"order", "billing", "user"}
        }
        existing_enum = conn.execute(
            """
            SELECT COUNT(*) FROM alerts
            WHERE alert_type = 'BEHAVIORAL' AND caller_id = ? AND timestamp >= ?
            """,
            (actor_key, window_start),
        ).fetchone()[0]

        if len(distinct_objects) >= 3 and existing_enum == 0:
            triggered.append(
                _insert_alert(
                    conn=conn,
                    traffic_log_id=traffic_log_id,
                    parsed=parsed,
                    alert_type="BEHAVIORAL",
                    severity="HIGH",
                    risk_score=88,
                    title="Behavioral Anomaly: Rapid Object ID Enumeration",
                    description=(
                        f"Caller '{actor_key}' queried {len(distinct_objects)} distinct "
                        f"sensitive object IDs within 60 seconds: {sorted(distinct_objects)}."
                    ),
                    evidence={
                        "caller_id": actor_key,
                        "distinct_object_ids": sorted(distinct_objects),
                        "window_seconds": 60,
                    },
                )
            )

    return triggered


def compute_caller_risk_profiles(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Summarize behavioral risk score (0-100) per caller from logs and alerts."""
    rows = conn.execute(
        """
        SELECT caller_id,
               MAX(caller_role) AS caller_role,
               COUNT(*) AS total_requests,
               COUNT(DISTINCT normalized_path) AS unique_endpoints
        FROM traffic_logs
        GROUP BY caller_id
        ORDER BY total_requests DESC
        """
    ).fetchall()

    profiles: list[dict[str, Any]] = []
    for r in rows:
        cid = r["caller_id"]
        alert_stats = conn.execute(
            """
            SELECT COUNT(*) AS alert_count, COALESCE(MAX(risk_score), 0) AS max_risk
            FROM alerts WHERE caller_id = ?
            """,
            (cid,),
        ).fetchone()
        alert_count = alert_stats["alert_count"]
        base_risk = int(alert_stats["max_risk"])
        risk_score = min(100, base_risk + min(15, alert_count * 3)) if alert_count > 0 else 5
        profiles.append(
            {
                "caller_id": cid,
                "caller_role": r["caller_role"],
                "total_requests": r["total_requests"],
                "unique_endpoints": r["unique_endpoints"],
                "alert_count": alert_count,
                "risk_score": risk_score,
                "risk_level": (
                    "CRITICAL"
                    if risk_score >= 90
                    else "HIGH"
                    if risk_score >= 70
                    else "MEDIUM"
                    if risk_score >= 40
                    else "LOW"
                ),
            }
        )
    return profiles
