"""Ingestion router: receives raw traffic, masks PII, runs all 4 detection engines, and persists to SQLite."""

from __future__ import annotations

import json
from typing import Any
from fastapi import APIRouter, Request

from backend.database import get_connection, get_setting
from backend.models import RawTrafficEvent
from backend.services.behavioral_engine import analyze_behavior_and_rate_limit
from backend.services.bfla_engine import analyze_bfla
from backend.services.bola_engine import analyze_bola_and_bopla
from backend.services.shadow_api_engine import analyze_shadow_and_zombie_api
from backend.services.traffic_parser import parse_and_mask_traffic

router = APIRouter(prefix="/api/v1", tags=["ingestion"])


@router.post("/ingest")
def ingest_traffic(event: RawTrafficEvent, request: Request) -> dict[str, Any]:
    """Ingest raw sidecar/eBPF event, mask PII, run BOLA/BFLA/Shadow/Behavioral engines."""
    db_path = request.app.state.db_path
    with get_connection(db_path) as conn:
        masking_enabled = get_setting(conn, "pii_masking_enabled", "true").lower() == "true"
        parsed = parse_and_mask_traffic(event, pii_masking_enabled=masking_enabled)

        cur = conn.execute(
            """
            INSERT INTO traffic_logs (
                timestamp, source, method, raw_path, normalized_path, query,
                caller_id, caller_role, object_type, object_id, status_code,
                request_headers_json, request_body_json, response_body_json,
                pii_redacted_count, sidecar_overhead_ms, upstream_latency_ms,
                blocked, block_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parsed.timestamp,
                parsed.source,
                parsed.method,
                parsed.raw_path,
                parsed.normalized_path,
                parsed.query,
                parsed.caller_id,
                parsed.caller_role,
                parsed.object_type,
                parsed.object_id,
                parsed.status_code,
                json.dumps(parsed.request_headers),
                json.dumps(parsed.request_json) if parsed.request_json is not None else None,
                json.dumps(parsed.response_json) if parsed.response_json is not None else None,
                parsed.pii_redacted_count,
                parsed.sidecar_overhead_ms,
                parsed.upstream_latency_ms,
                1 if parsed.blocked else 0,
                parsed.block_reason,
            ),
        )
        log_id = cur.lastrowid

        alerts_triggered: list[dict[str, Any]] = []
        alerts_triggered.extend(analyze_bola_and_bopla(conn, log_id, parsed))
        alerts_triggered.extend(analyze_bfla(conn, log_id, parsed))
        alerts_triggered.extend(analyze_shadow_and_zombie_api(conn, log_id, parsed))
        alerts_triggered.extend(analyze_behavior_and_rate_limit(conn, log_id, parsed))

        conn.commit()

    return {
        "status": "ingested",
        "traffic_log_id": log_id,
        "method": parsed.method,
        "normalized_path": parsed.normalized_path,
        "caller_id": parsed.caller_id,
        "caller_role": parsed.caller_role,
        "object_id": parsed.object_id,
        "pii_redacted_count": parsed.pii_redacted_count,
        "alerts_triggered": alerts_triggered,
    }
