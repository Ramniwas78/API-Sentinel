"""
Module 3: BOLA (Broken Object Level Authorization) & BOPLA Detection Engine.

Detects:
1. Cross-user object access on billing, orders, and user profile endpoints:
   - Compares caller_id against target path user_id.
   - Compares caller_id against response owner_id (e.g. billing/order owner).
   - Maintains a learned `user_object_map` in SQLite so User A requesting an
     object previously owned by User B is flagged immediately.
2. BOPLA (Broken Object Property Level Authorization):
   - Flags unauthorized modifications of privileged properties (role, wallet_balance, etc.).
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Optional

from backend.models import ParsedTrafficRecord
from backend.services.owasp_mapper import get_owasp_label

RESTRICTED_PROPERTIES = {"role", "wallet_balance", "is_admin", "permissions", "credit_limit"}


def _insert_alert(
    conn: sqlite3.Connection,
    traffic_log_id: int,
    parsed: ParsedTrafficRecord,
    alert_type: str,
    severity: str,
    risk_score: int,
    title: str,
    description: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    owasp_category = get_owasp_label(alert_type)
    status = "BLOCKED" if parsed.blocked else "OPEN"
    cur = conn.execute(
        """
        INSERT INTO alerts (
            timestamp, traffic_log_id, alert_type, severity, owasp_category,
            caller_id, endpoint, object_id, risk_score, title, description,
            status, evidence_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            parsed.timestamp,
            traffic_log_id,
            alert_type,
            severity,
            owasp_category,
            parsed.caller_id,
            parsed.normalized_path,
            parsed.object_id,
            risk_score,
            title,
            description,
            status,
            json.dumps(evidence),
        ),
    )
    return {
        "id": cur.lastrowid,
        "alert_type": alert_type,
        "severity": severity,
        "owasp_category": owasp_category,
        "risk_score": risk_score,
        "title": title,
        "caller_id": parsed.caller_id,
        "endpoint": parsed.normalized_path,
        "object_id": parsed.object_id,
    }


def _record_ownership(
    conn: sqlite3.Connection,
    owner_id: str,
    object_type: str,
    object_id: str,
    timestamp: str,
) -> None:
    conn.execute(
        """
        INSERT INTO user_object_map (caller_id, object_type, object_id, first_seen, access_count)
        VALUES (?, ?, ?, ?, 1)
        ON CONFLICT(caller_id, object_type, object_id)
        DO UPDATE SET access_count = access_count + 1
        """,
        (owner_id, object_type, object_id, timestamp),
    )


def _extract_owner_id(resp_json: Any) -> Optional[str]:
    if not isinstance(resp_json, dict):
        return None
    if "owner_id" in resp_json and resp_json["owner_id"]:
        return str(resp_json["owner_id"])
    nested = resp_json.get("data")
    if isinstance(nested, dict) and nested.get("owner_id"):
        return str(nested["owner_id"])
    return None


def analyze_bola_and_bopla(
    conn: sqlite3.Connection,
    traffic_log_id: int,
    parsed: ParsedTrafficRecord,
) -> list[dict[str, Any]]:
    """Run BOLA and BOPLA heuristics against a parsed traffic record."""
    triggered: list[dict[str, Any]] = []
    resp_json = parsed.response_json
    req_json = parsed.request_json

    # 1. Learn ownership when a caller creates an order (POST /api/v2/orders -> 201)
    if (
        parsed.method == "POST"
        and parsed.normalized_path == "/api/v2/orders"
        and parsed.status_code in {200, 201}
        and isinstance(resp_json, dict)
        and resp_json.get("order_id")
    ):
        owner = str(resp_json.get("owner_id") or parsed.caller_id)
        if owner != "anonymous":
            _record_ownership(conn, owner, "order", str(resp_json["order_id"]), parsed.timestamp)

    # 2. Check BOLA on object-bearing endpoints (/billing/{user_id}, /orders/{order_id}, /users/{user_id})
    if parsed.object_type in {"billing", "order", "user"} and parsed.object_id:
        is_admin = parsed.caller_role == "admin"
        response_owner = _extract_owner_id(resp_json)

        known_owners = [
            r["caller_id"]
            for r in conn.execute(
                "SELECT caller_id FROM user_object_map WHERE object_type = ? AND object_id = ?",
                (parsed.object_type, parsed.object_id),
            ).fetchall()
        ]

        # Record true ownership if response reveals owner_id
        if response_owner and response_owner != "anonymous":
            _record_ownership(
                conn, response_owner, parsed.object_type, parsed.object_id, parsed.timestamp
            )
            if response_owner not in known_owners:
                known_owners.append(response_owner)

        # Direct path user_id ownership rule for /billing/{user_id} and /users/{user_id}
        expected_owner: Optional[str] = response_owner
        if parsed.object_type in {"billing", "user"} and parsed.object_id.startswith("user_"):
            expected_owner = parsed.object_id
        elif not expected_owner and known_owners:
            expected_owner = known_owners[0]

        bola_detected = False
        reason = ""

        if not is_admin:
            if parsed.caller_id == "anonymous" and expected_owner:
                bola_detected = True
                reason = (
                    f"Unauthenticated caller accessed {parsed.object_type} '{parsed.object_id}' "
                    f"belonging to '{expected_owner}'."
                )
            elif expected_owner and parsed.caller_id != expected_owner:
                bola_detected = True
                reason = (
                    f"Cross-user object access: '{parsed.caller_id}' ({parsed.caller_role}) "
                    f"accessed {parsed.object_type} '{parsed.object_id}' owned by '{expected_owner}'."
                )
            elif (
                not expected_owner
                and parsed.caller_id != "anonymous"
                and known_owners
                and parsed.caller_id not in known_owners
            ):
                bola_detected = True
                reason = (
                    f"Caller '{parsed.caller_id}' requested {parsed.object_type} "
                    f"'{parsed.object_id}' mapped to {known_owners}."
                )

        if bola_detected:
            triggered.append(
                _insert_alert(
                    conn=conn,
                    traffic_log_id=traffic_log_id,
                    parsed=parsed,
                    alert_type="BOLA",
                    severity="CRITICAL",
                    risk_score=92,
                    title=f"Cross-User {parsed.object_type.title()} Access (BOLA)",
                    description=reason,
                    evidence={
                        "caller_id": parsed.caller_id,
                        "caller_role": parsed.caller_role,
                        "expected_owner": expected_owner or known_owners,
                        "object_type": parsed.object_type,
                        "object_id": parsed.object_id,
                        "raw_path": parsed.raw_path,
                        "status_code": parsed.status_code,
                    },
                )
            )
        elif parsed.caller_id != "anonymous" and parsed.status_code < 400:
            _record_ownership(
                conn, parsed.caller_id, parsed.object_type, parsed.object_id, parsed.timestamp
            )

    # 3. Check BOPLA (Property-Level Authorization) on PATCH/PUT/POST updates
    if (
        parsed.method in {"PATCH", "PUT"}
        and parsed.caller_role != "admin"
        and isinstance(req_json, dict)
    ):
        attempted_restricted = sorted(set(req_json.keys()) & RESTRICTED_PROPERTIES)
        if attempted_restricted:
            triggered.append(
                _insert_alert(
                    conn=conn,
                    traffic_log_id=traffic_log_id,
                    parsed=parsed,
                    alert_type="BOPLA",
                    severity="HIGH",
                    risk_score=85,
                    title="Restricted Property Tampering Attempt (BOPLA)",
                    description=(
                        f"Caller '{parsed.caller_id}' ({parsed.caller_role}) attempted to modify "
                        f"restricted fields: {', '.join(attempted_restricted)}."
                    ),
                    evidence={
                        "caller_id": parsed.caller_id,
                        "caller_role": parsed.caller_role,
                        "restricted_fields": attempted_restricted,
                        "raw_path": parsed.raw_path,
                        "blocked": parsed.blocked,
                    },
                )
            )

    return triggered
