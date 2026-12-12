"""Tests for Module 5: Shadow & Zombie API Discovery + OpenAPI Schema Inference."""

import json
from pathlib import Path
from fastapi.testclient import TestClient

from backend.main import create_backend_app


def test_shadow_and_zombie_api_discovery_and_openapi_generation(tmp_path: Path) -> None:
    app = create_backend_app(db_path=tmp_path / "shadow_test.db")
    with TestClient(app) as client:
        # 1. Official endpoint
        client.post(
            "/api/v1/ingest",
            json={
                "method": "GET",
                "path": "/api/v2/products",
                "status_code": 200,
                "response_body": json.dumps({"items": []}),
            },
        )
        # 2. Undocumented Shadow API
        s_resp = client.post(
            "/api/v1/ingest",
            json={
                "method": "GET",
                "path": "/api/v2/internal/debug/config",
                "status_code": 200,
                "response_body": json.dumps({"debug_mode": True, "environment": "local-lab"}),
            },
        )
        shadow_alerts = [a for a in s_resp.json()["alerts_triggered"] if a["alert_type"] == "SHADOW_API"]
        assert len(shadow_alerts) == 1
        assert "API9:2023" in shadow_alerts[0]["owasp_category"]

        # 3. Deprecated Zombie API
        z_resp = client.post(
            "/api/v1/ingest",
            json={
                "method": "GET",
                "path": "/api/v1/legacy/billing/user_101",
                "request_headers": {"Authorization": "Bearer tok_customer_101"},
                "status_code": 200,
                "response_body": json.dumps({"api_version": "v1-deprecated"}),
            },
        )
        zombie_alerts = [a for a in z_resp.json()["alerts_triggered"] if a["alert_type"] == "ZOMBIE_API"]
        assert len(zombie_alerts) == 1

        shadow_view = client.get("/api/v1/shadow-apis").json()
        assert shadow_view["official_count"] == 1
        assert shadow_view["shadow_count"] == 1
        assert shadow_view["zombie_count"] == 1
        assert "/api/v2/internal/debug/config" in shadow_view["auto_generated_openapi"]["paths"]
