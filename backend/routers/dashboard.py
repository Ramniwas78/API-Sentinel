"""Dashboard query & SOC reporting router for all 9 UI views."""

from __future__ import annotations

import json
from typing import Any, Optional
from fastapi import APIRouter, HTTPException, Request

from backend.database import get_all_settings, get_connection
from backend.services.behavioral_engine import compute_caller_risk_profiles
from backend.services.bfla_engine import load_role_matrix
from backend.services.shadow_api_engine import build_inferred_openapi_spec
from interceptor_sidecar.safe_traffic_generator import run_simulation

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


def _serialize_alerts(rows: list[Any]) -> list[dict[str, Any]]:
    return [
        {
            "id": r["id"],
            "timestamp": r["timestamp"],
            "traffic_log_id": r["traffic_log_id"],
            "alert_type": r["alert_type"],
            "severity": r["severity"],
            "owasp_category": r["owasp_category"],
            "caller_id": r["caller_id"],
            "endpoint": r["endpoint"],
            "object_id": r["object_id"],
            "risk_score": r["risk_score"],
            "title": r["title"],
            "description": r["description"],
            "status": r["status"],
            "evidence": json.loads(r["evidence_json"]),
        }
        for r in rows
    ]


@router.get("/health")
def health(request: Request) -> dict[str, Any]:
    with get_connection(request.app.state.db_path) as conn:
        total_logs = conn.execute("SELECT COUNT(*) FROM traffic_logs").fetchone()[0]
        total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    return {
        "status": "ok",
        "service": "api-sentinel-backend",
        "traffic_logs": total_logs,
        "alerts": total_alerts,
    }


@router.get("/traffic")
def list_traffic(
    request: Request,
    method: Optional[str] = None,
    blocked_only: bool = False,
    limit: int = 100,
) -> dict[str, Any]:
    query = "SELECT * FROM traffic_logs WHERE 1=1"
    params: list[Any] = []
    if method:
        query += " AND method = ?"
        params.append(method.upper())
    if blocked_only:
        query += " AND blocked = 1"
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with get_connection(request.app.state.db_path) as conn:
        rows = conn.execute(query, params).fetchall()

    items = [
        {
            "id": r["id"],
            "timestamp": r["timestamp"],
            "source": r["source"],
            "method": r["method"],
            "raw_path": r["raw_path"],
            "normalized_path": r["normalized_path"],
            "query": r["query"],
            "caller_id": r["caller_id"],
            "caller_role": r["caller_role"],
            "object_type": r["object_type"],
            "object_id": r["object_id"],
            "status_code": r["status_code"],
            "request_headers": json.loads(r["request_headers_json"]),
            "request_body": json.loads(r["request_body_json"]) if r["request_body_json"] else None,
            "response_body": json.loads(r["response_body_json"]) if r["response_body_json"] else None,
            "pii_redacted_count": r["pii_redacted_count"],
            "sidecar_overhead_ms": r["sidecar_overhead_ms"],
            "upstream_latency_ms": r["upstream_latency_ms"],
            "blocked": bool(r["blocked"]),
            "block_reason": r["block_reason"],
        }
        for r in rows
    ]
    return {"count": len(items), "items": items}


@router.get("/overview")
def overview_stats(request: Request) -> dict[str, Any]:
    with get_connection(request.app.state.db_path) as conn:
        total_requests = conn.execute("SELECT COUNT(*) FROM traffic_logs").fetchone()[0]
        total_pii_masked = conn.execute(
            "SELECT COALESCE(SUM(pii_redacted_count), 0) FROM traffic_logs"
        ).fetchone()[0]
        avg_overhead = conn.execute(
            "SELECT COALESCE(AVG(sidecar_overhead_ms), 0) FROM traffic_logs"
        ).fetchone()[0]
        total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        open_alerts = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'"
        ).fetchone()[0]
        blocked_count = conn.execute(
            "SELECT COUNT(*) FROM traffic_logs WHERE blocked = 1"
        ).fetchone()[0]

        by_type = {
            r["alert_type"]: r["cnt"]
            for r in conn.execute(
                "SELECT alert_type, COUNT(*) AS cnt FROM alerts GROUP BY alert_type"
            ).fetchall()
        }
        by_severity = {
            r["severity"]: r["cnt"]
            for r in conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
            ).fetchall()
        }
        inv_counts = {
            r["classification"]: r["cnt"]
            for r in conn.execute(
                "SELECT classification, COUNT(*) AS cnt FROM endpoints_inventory GROUP BY classification"
            ).fetchall()
        }
        recent_alerts = _serialize_alerts(
            conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 6").fetchall()
        )
        caller_risks = compute_caller_risk_profiles(conn)
        settings = get_all_settings(conn)

    return {
        "total_requests": total_requests,
        "total_alerts": total_alerts,
        "open_alerts": open_alerts,
        "blocked_requests": blocked_count,
        "pii_fields_masked": total_pii_masked,
        "avg_sidecar_overhead_ms": round(float(avg_overhead), 3),
        "enforcement_mode": settings["enforcement_mode"],
        "alerts_by_type": by_type,
        "alerts_by_severity": by_severity,
        "inventory_summary": {
            "official": inv_counts.get("OFFICIAL", 0),
            "shadow": inv_counts.get("SHADOW", 0),
            "zombie": inv_counts.get("ZOMBIE", 0),
        },
        "recent_alerts": recent_alerts,
        "caller_risk_profiles": caller_risks,
    }


@router.get("/alerts")
def list_alerts(
    request: Request,
    alert_type: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 100,
) -> dict[str, Any]:
    query = "SELECT * FROM alerts WHERE 1=1"
    params: list[Any] = []
    if alert_type:
        query += " AND alert_type = ?"
        params.append(alert_type.upper())
    if severity:
        query += " AND severity = ?"
        params.append(severity.upper())
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with get_connection(request.app.state.db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    items = _serialize_alerts(rows)
    return {"count": len(items), "items": items}


@router.post("/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: int, request: Request) -> dict[str, Any]:
    with get_connection(request.app.state.db_path) as conn:
        cur = conn.execute(
            "UPDATE alerts SET status = 'RESOLVED' WHERE id = ?", (alert_id,)
        )
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Alert not found")
    return {"id": alert_id, "status": "RESOLVED"}


@router.get("/bola")
def bola_dashboard_view(request: Request) -> dict[str, Any]:
    with get_connection(request.app.state.db_path) as conn:
        alert_rows = conn.execute(
            "SELECT * FROM alerts WHERE alert_type IN ('BOLA', 'BOPLA') ORDER BY id DESC LIMIT 100"
        ).fetchall()
        ownership_rows = conn.execute(
            "SELECT * FROM user_object_map ORDER BY access_count DESC, first_seen DESC LIMIT 100"
        ).fetchall()

    alerts = _serialize_alerts(alert_rows)
    return {
        "total_bola_alerts": sum(1 for a in alerts if a["alert_type"] == "BOLA"),
        "total_bopla_alerts": sum(1 for a in alerts if a["alert_type"] == "BOPLA"),
        "alerts": alerts,
        "user_object_map": [dict(r) for r in ownership_rows],
    }


@router.get("/bfla")
def bfla_dashboard_view(request: Request) -> dict[str, Any]:
    with get_connection(request.app.state.db_path) as conn:
        alert_rows = conn.execute(
            "SELECT * FROM alerts WHERE alert_type = 'BFLA' ORDER BY id DESC LIMIT 100"
        ).fetchall()
    alerts = _serialize_alerts(alert_rows)
    return {
        "total_bfla_alerts": len(alerts),
        "role_permission_matrix": load_role_matrix(),
        "alerts": alerts,
    }


@router.get("/inventory")
def endpoint_inventory(request: Request) -> dict[str, Any]:
    with get_connection(request.app.state.db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM endpoints_inventory ORDER BY hit_count DESC, id DESC"
        ).fetchall()
    items = [
        {
            "id": r["id"],
            "method": r["method"],
            "normalized_path": r["normalized_path"],
            "classification": r["classification"],
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
            "hit_count": r["hit_count"],
            "risk_level": r["risk_level"],
            "inferred_schema": json.loads(r["inferred_schema_json"]),
        }
        for r in rows
    ]
    return {"count": len(items), "items": items}


@router.get("/shadow-apis")
def shadow_apis_view(request: Request) -> dict[str, Any]:
    with get_connection(request.app.state.db_path) as conn:
        inv_rows = conn.execute(
            "SELECT * FROM endpoints_inventory ORDER BY hit_count DESC"
        ).fetchall()
        alert_rows = conn.execute(
            "SELECT * FROM alerts WHERE alert_type IN ('SHADOW_API', 'ZOMBIE_API') ORDER BY id DESC"
        ).fetchall()
        auto_openapi = build_inferred_openapi_spec(conn)

    shadow_eps = []
    zombie_eps = []
    official_count = 0
    for r in inv_rows:
        item = {
            "id": r["id"],
            "method": r["method"],
            "normalized_path": r["normalized_path"],
            "classification": r["classification"],
            "hit_count": r["hit_count"],
            "risk_level": r["risk_level"],
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
            "inferred_schema": json.loads(r["inferred_schema_json"]),
        }
        if r["classification"] == "SHADOW":
            shadow_eps.append(item)
        elif r["classification"] == "ZOMBIE":
            zombie_eps.append(item)
        else:
            official_count += 1

    return {
        "official_count": official_count,
        "shadow_count": len(shadow_eps),
        "zombie_count": len(zombie_eps),
        "shadow_endpoints": shadow_eps,
        "zombie_endpoints": zombie_eps,
        "alerts": _serialize_alerts(alert_rows),
        "auto_generated_openapi": auto_openapi,
    }


@router.get("/reports")
def vulnerability_reports(request: Request) -> dict[str, Any]:
    with get_connection(request.app.state.db_path) as conn:
        alerts = _serialize_alerts(
            conn.execute("SELECT * FROM alerts ORDER BY risk_score DESC, id DESC").fetchall()
        )
        owasp_rows = conn.execute(
            """
            SELECT owasp_category, COUNT(*) AS count, MAX(severity) AS top_severity
            FROM alerts
            GROUP BY owasp_category
            ORDER BY count DESC
            """
        ).fetchall()
        risk_profiles = compute_caller_risk_profiles(conn)
        total_logs = conn.execute("SELECT COUNT(*) FROM traffic_logs").fetchone()[0]

    open_critical = sum(1 for a in alerts if a["severity"] == "CRITICAL" and a["status"] == "OPEN")
    open_high = sum(1 for a in alerts if a["severity"] == "HIGH" and a["status"] == "OPEN")
    posture_score = max(10, 100 - (open_critical * 12 + open_high * 6))

    return {
        "security_posture_score": posture_score,
        "total_requests_analyzed": total_logs,
        "total_vulnerabilities": len(alerts),
        "owasp_breakdown": [dict(r) for r in owasp_rows],
        "caller_risk_profiles": risk_profiles,
        "vulnerabilities": alerts,
    }


@router.get("/logs")
def security_logs(request: Request, limit: int = 100) -> dict[str, Any]:
    with get_connection(request.app.state.db_path) as conn:
        alerts = _serialize_alerts(
            conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        )
        blocked_rows = conn.execute(
            "SELECT id, timestamp, method, raw_path, caller_id, status_code, block_reason FROM traffic_logs WHERE blocked = 1 ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return {
        "alerts": alerts,
        "blocked_events": [dict(r) for r in blocked_rows],
    }


@router.post("/simulate")
def trigger_local_simulation(burst: int = 16) -> dict[str, Any]:
    """Run controlled localhost attack & traffic simulation against the sidecar (:8080)."""
    try:
        return run_simulation(base_url="http://127.0.0.1:8080", burst_count=burst)
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Sidecar (127.0.0.1:8080) or Lab (127.0.0.1:8001) unreachable: {exc}",
        ) from exc
