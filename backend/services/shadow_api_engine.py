"""
Module 5: Shadow API & Zombie API Discovery Engine.

Responsibilities:
1. Infer OpenAPI-style JSON schema properties from live observed payloads.
2. Compare observed endpoints against the official OpenAPI/Swagger specification.
3. Classify every endpoint as OFFICIAL, SHADOW, or ZOMBIE and alert on rogue APIs.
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


def _infer_json_type(val: Any) -> str:
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, int):
        return "integer"
    if isinstance(val, float):
        return "number"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "object"
    return "string"


def infer_schema_fragment(parsed: ParsedTrafficRecord) -> dict[str, Any]:
    """Build an OpenAPI 3.0 schema fragment from observed request & response payloads."""
    req_props: dict[str, str] = {}
    if isinstance(parsed.request_json, dict):
        req_props = {k: _infer_json_type(v) for k, v in parsed.request_json.items()}

    resp_props: dict[str, str] = {}
    if isinstance(parsed.response_json, dict):
        resp_props = {k: _infer_json_type(v) for k, v in parsed.response_json.items()}

    return {
        "method": parsed.method,
        "path": parsed.normalized_path,
        "observed_status_codes": [parsed.status_code],
        "request_properties": req_props,
        "response_properties": resp_props,
    }


def _merge_schema(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    statuses = sorted(
        set(existing.get("observed_status_codes", []))
        | set(incoming.get("observed_status_codes", []))
    )
    req_props = {**existing.get("request_properties", {}), **incoming.get("request_properties", {})}
    resp_props = {
        **existing.get("response_properties", {}),
        **incoming.get("response_properties", {}),
    }
    return {
        "method": incoming["method"],
        "path": incoming["path"],
        "observed_status_codes": statuses,
        "request_properties": req_props,
        "response_properties": resp_props,
    }


def load_official_endpoints(spec_path: Path = OFFICIAL_SPEC_PATH) -> set[tuple[str, str]]:
    if not spec_path.exists():
        return set()
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    official: set[tuple[str, str]] = set()
    for path, methods in spec.get("paths", {}).items():
        for method in methods.keys():
            official.add((method.upper(), path))
    return official


def classify_endpoint(
    method: str,
    normalized_path: str,
    official_endpoints: set[tuple[str, str]],
) -> tuple[str, str]:
    """Classify endpoint as OFFICIAL, ZOMBIE, or SHADOW with a base risk level."""
    if (method.upper(), normalized_path) in official_endpoints:
        return "OFFICIAL", "LOW"

    lower_path = normalized_path.lower()
    if "/v1/" in lower_path or "/legacy/" in lower_path or "/deprecated/" in lower_path:
        return "ZOMBIE", "HIGH"

    risk = "CRITICAL" if ("/internal/" in lower_path or "/export" in lower_path or "/debug" in lower_path) else "HIGH"
    return "SHADOW", risk


def analyze_shadow_and_zombie_api(
    conn: sqlite3.Connection,
    traffic_log_id: int,
    parsed: ParsedTrafficRecord,
    spec_path: Path = OFFICIAL_SPEC_PATH,
) -> list[dict[str, Any]]:
    """Update endpoint inventory with inferred schema and emit Shadow/Zombie API alerts."""
    official_endpoints = load_official_endpoints(spec_path)
    classification, risk_level = classify_endpoint(
        parsed.method, parsed.normalized_path, official_endpoints
    )
    incoming_schema = infer_schema_fragment(parsed)

    existing_row = conn.execute(
        "SELECT id, hit_count, inferred_schema_json FROM endpoints_inventory WHERE method = ? AND normalized_path = ?",
        (parsed.method, parsed.normalized_path),
    ).fetchone()

    is_newly_discovered = existing_row is None
    if existing_row:
        merged_schema = _merge_schema(
            json.loads(existing_row["inferred_schema_json"]), incoming_schema
        )
        conn.execute(
            """
            UPDATE endpoints_inventory
            SET last_seen = ?, hit_count = hit_count + 1,
                inferred_schema_json = ?, classification = ?, risk_level = ?
            WHERE id = ?
            """,
            (
                parsed.timestamp,
                json.dumps(merged_schema),
                classification,
                risk_level,
                existing_row["id"],
            ),
        )
    else:
        conn.execute(
            """
            INSERT INTO endpoints_inventory (
                method, normalized_path, classification, first_seen, last_seen,
                hit_count, inferred_schema_json, risk_level
            ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                parsed.method,
                parsed.normalized_path,
                classification,
                parsed.timestamp,
                parsed.timestamp,
                json.dumps(incoming_schema),
                risk_level,
            ),
        )

    if classification == "OFFICIAL" or not is_newly_discovered:
        return []

    alert_type = "ZOMBIE_API" if classification == "ZOMBIE" else "SHADOW_API"
    severity = "CRITICAL" if risk_level == "CRITICAL" else "HIGH"
    risk_score = 90 if severity == "CRITICAL" else 78
    title = (
        f"Deprecated Zombie API Discovered ({parsed.method} {parsed.normalized_path})"
        if classification == "ZOMBIE"
        else f"Undocumented Shadow API Discovered ({parsed.method} {parsed.normalized_path})"
    )
    desc = (
        f"Observed live traffic to '{parsed.method} {parsed.normalized_path}', which is NOT "
        f"registered in the official OpenAPI specification (classified as {classification})."
    )
    alert = _insert_alert(
        conn=conn,
        traffic_log_id=traffic_log_id,
        parsed=parsed,
        alert_type=alert_type,
        severity=severity,
        risk_score=risk_score,
        title=title,
        description=desc,
        evidence={
            "classification": classification,
            "method": parsed.method,
            "normalized_path": parsed.normalized_path,
            "raw_path": parsed.raw_path,
            "inferred_schema": incoming_schema,
        },
    )
    return [alert]


def build_inferred_openapi_spec(conn: sqlite3.Connection) -> dict[str, Any]:
    """Generate a full OpenAPI 3.0.3 document from all runtime-observed endpoints."""
    rows = conn.execute(
        "SELECT * FROM endpoints_inventory ORDER BY normalized_path ASC, method ASC"
    ).fetchall()

    paths: dict[str, Any] = {}
    for row in rows:
        schema = json.loads(row["inferred_schema_json"])
        path = row["normalized_path"]
        method_lower = row["method"].lower()
        paths.setdefault(path, {})
        paths[path][method_lower] = {
            "summary": f"[{row['classification']}] Observed {row['hit_count']}x",
            "x-sentinel-classification": row["classification"],
            "x-sentinel-risk-level": row["risk_level"],
            "responses": {
                str(code): {
                    "description": "Observed runtime response",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    k: {"type": v}
                                    for k, v in schema.get("response_properties", {}).items()
                                },
                            }
                        }
                    },
                }
                for code in schema.get("observed_status_codes", [200])
            },
        }

    return {
        "openapi": "3.0.3",
        "info": {
            "title": "API-Sentinel Auto-Discovered Runtime OpenAPI Spec",
            "version": "runtime-1.0",
        },
        "paths": paths,
    }
