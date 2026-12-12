"""
Module 4: BFLA (Broken Function Level Authorization) Detection Engine.

Compares caller role (`anonymous`, `customer`, `support`, `admin`) against
official OpenAPI `x-required-roles` and administrative endpoint policies.
"""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any

from backend.models import ParsedTrafficRecord
from backend.services.bola_engine import _insert_alert

OFFICIAL_SPEC_PATH = (
    Path(__file__).resolve().parents[2] / "lab_target_app" / "openapi_official.json"
)


def load_role_matrix(spec_path: Path = OFFICIAL_SPEC_PATH) -> list[dict[str, Any]]:
    """Build role-vs-endpoint permission matrix from the official OpenAPI contract."""
    if not spec_path.exists():
        return []
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    matrix: list[dict[str, Any]] = []
    for path, methods in spec.get("paths", {}).items():
        for method, meta in methods.items():
            roles = meta.get("x-required-roles", ["customer", "support", "admin"])
            matrix.append(
                {
                    "method": method.upper(),
                    "path": path,
                    "allowed_roles": roles,
                    "summary": meta.get("summary", ""),
                }
            )
    return matrix


def analyze_bfla(
    conn: sqlite3.Connection,
    traffic_log_id: int,
    parsed: ParsedTrafficRecord,
    spec_path: Path = OFFICIAL_SPEC_PATH,
) -> list[dict[str, Any]]:
    """Detect unauthorized access to restricted or administrative API functions."""
    matrix = load_role_matrix(spec_path)
    allowed_roles: list[str] | None = None

    for rule in matrix:
        if rule["method"] == parsed.method and rule["path"] == parsed.normalized_path:
            allowed_roles = rule["allowed_roles"]
            break

    # Fallback privilege rule for admin/internal endpoints even if undocumented
    if allowed_roles is None:
        if "/admin/" in parsed.normalized_path:
            allowed_roles = ["admin"]
        elif "/internal/" in parsed.normalized_path:
            allowed_roles = ["admin"]
        elif parsed.method == "DELETE":
            allowed_roles = ["admin"]
        else:
            return []

    if parsed.caller_role in allowed_roles:
        return []

    is_admin_or_destructive = (
        "/admin/" in parsed.normalized_path
        or "/internal/" in parsed.normalized_path
        or parsed.method == "DELETE"
    )
    severity = "CRITICAL" if is_admin_or_destructive else "HIGH"
    risk_score = 94 if is_admin_or_destructive else 80

    alert = _insert_alert(
        conn=conn,
        traffic_log_id=traffic_log_id,
        parsed=parsed,
        alert_type="BFLA",
        severity=severity,
        risk_score=risk_score,
        title=f"Unauthorized Function Access ({parsed.method} {parsed.normalized_path})",
        description=(
            f"Caller '{parsed.caller_id}' with role '{parsed.caller_role}' invoked "
            f"'{parsed.method} {parsed.normalized_path}', which requires role in {allowed_roles}."
        ),
        evidence={
            "caller_id": parsed.caller_id,
            "caller_role": parsed.caller_role,
            "allowed_roles": allowed_roles,
            "method": parsed.method,
            "endpoint": parsed.normalized_path,
            "status_code": parsed.status_code,
        },
    )
    return [alert]
