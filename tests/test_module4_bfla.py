"""Tests for Module 4: BFLA Detection Engine (Role vs Function Matrix)."""

from pathlib import Path
from fastapi.testclient import TestClient

from backend.main import create_backend_app


def test_admin_calling_admin_endpoint_allowed(tmp_path: Path) -> None:
    app = create_backend_app(db_path=tmp_path / "bfla_admin.db")
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/ingest",
            json={
                "method": "GET",
                "path": "/api/v2/admin/users",
                "request_headers": {"Authorization": "Bearer tok_admin_900"},
                "status_code": 200,
            },
        )
        assert resp.status_code == 200
        assert all(a["alert_type"] != "BFLA" for a in resp.json()["alerts_triggered"])


def test_customer_calling_admin_endpoints_triggers_bfla(tmp_path: Path) -> None:
    app = create_backend_app(db_path=tmp_path / "bfla_attack.db")
    with TestClient(app) as client:
        r1 = client.post(
            "/api/v1/ingest",
            json={
                "method": "GET",
                "path": "/api/v2/admin/users",
                "request_headers": {"Authorization": "Bearer tok_customer_101"},
                "status_code": 200,
            },
        )
        bfla_alerts = [a for a in r1.json()["alerts_triggered"] if a["alert_type"] == "BFLA"]
        assert len(bfla_alerts) == 1
        assert bfla_alerts[0]["severity"] == "CRITICAL"
        assert "API5:2023" in bfla_alerts[0]["owasp_category"]

        bfla_view = client.get("/api/v1/bfla").json()
        assert bfla_view["total_bfla_alerts"] == 1
        assert len(bfla_view["role_permission_matrix"]) >= 8
