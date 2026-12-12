"""Tests for Module 6: Behavioral Risk Scoring, Rate Limiting, Reports, and Settings Enforcement."""

from pathlib import Path
import httpx
from fastapi.testclient import TestClient

from backend.main import create_backend_app
from interceptor_sidecar.sidecar_proxy import SidecarConfig, create_sidecar_app
from lab_target_app.app import app as lab_app, reset_store


def setup_function() -> None:
    reset_store()


def test_bot_burst_rate_limiting_and_enumeration_behavior(tmp_path: Path) -> None:
    app = create_backend_app(db_path=tmp_path / "behavioral.db")
    with TestClient(app) as client:
        # Lower rate limit to 6 rpm for fast test
        s_resp = client.put("/api/v1/settings", json={"rate_limit_rpm": 6})
        assert s_resp.status_code == 200
        assert s_resp.json()["rate_limit_rpm"] == 6

        # Simulate bot burst of 8 requests
        triggered_types: set[str] = set()
        for _ in range(8):
            r = client.post(
                "/api/v1/ingest",
                json={
                    "method": "GET",
                    "path": "/api/v2/products/prod_1",
                    "request_headers": {
                        "X-User-Id": "user_102",
                        "User-Agent": "SentinelLoadBot/1.0",
                    },
                    "status_code": 200,
                },
            )
            for a in r.json()["alerts_triggered"]:
                triggered_types.add(a["alert_type"])

        assert "RATE_LIMIT" in triggered_types

        # Simulate object enumeration across 3 distinct order IDs
        for oid in ("ord_5001", "ord_5002", "ord_5003"):
            r = client.post(
                "/api/v1/ingest",
                json={
                    "method": "GET",
                    "path": f"/api/v2/orders/{oid}",
                    "request_headers": {"Authorization": "Bearer tok_customer_101"},
                    "status_code": 200,
                },
            )
            for a in r.json()["alerts_triggered"]:
                triggered_types.add(a["alert_type"])

        assert "BEHAVIORAL" in triggered_types

        reports = client.get("/api/v1/reports").json()
        assert reports["total_vulnerabilities"] >= 2
        assert reports["security_posture_score"] < 100
        assert len(reports["caller_risk_profiles"]) >= 2


def test_sidecar_enforce_mode_blocks_bfla_and_rate_limits() -> None:
    config = SidecarConfig(
        upstream_url="http://127.0.0.1:8001",
        ingest_url=None,
        mode="enforce",
        rate_limit_rpm=4,
    )
    sidecar = create_sidecar_app(config, upstream_transport=httpx.ASGITransport(app=lab_app))

    with TestClient(sidecar) as client:
        # BFLA request by customer is blocked with 403 before hitting lab
        bfla_blocked = client.get(
            "/api/v2/admin/users",
            headers={"Authorization": "Bearer tok_customer_101"},
        )
        assert bfla_blocked.status_code == 403
        assert bfla_blocked.headers["X-API-Sentinel"] == "BLOCKED"

        # Rate limit burst blocks 5th request with 429
        statuses = [
            client.get("/api/v2/products", headers={"X-User-Id": "user_102"}).status_code
            for _ in range(5)
        ]
        assert statuses[:4] == [200, 200, 200, 200]
        assert statuses[4] == 429
