"""End-to-end API contract verification for all 9 React SOC Dashboard endpoints."""

import json
from pathlib import Path
from fastapi.testclient import TestClient

from backend.main import create_backend_app


def test_all_9_dashboard_endpoints_end_to_end(tmp_path: Path) -> None:
    app = create_backend_app(db_path=tmp_path / "e2e_dashboard.db")
    with TestClient(app) as client:
        events = [
            # Normal product & order create
            {"method": "GET", "path": "/api/v2/products", "status_code": 200, "response_body": json.dumps({"items": []})},
            {"method": "POST", "path": "/api/v2/orders", "request_headers": {"Authorization": "Bearer tok_customer_102"}, "status_code": 201, "response_body": json.dumps({"order_id": "ord_5010", "owner_id": "user_102"})},
            # BOLA
            {"method": "GET", "path": "/api/v2/billing/user_102", "request_headers": {"Authorization": "Bearer tok_customer_101"}, "status_code": 200, "response_body": json.dumps({"owner_id": "user_102", "card_number": "5500-6677-8899-1010", "billing_email": "priya@example.local"})},
            # BOPLA
            {"method": "PATCH", "path": "/api/v2/users/user_101", "request_headers": {"Authorization": "Bearer tok_customer_101"}, "request_body": json.dumps({"role": "admin"}), "status_code": 200},
            # BFLA
            {"method": "GET", "path": "/api/v2/admin/users", "request_headers": {"Authorization": "Bearer tok_customer_101"}, "status_code": 200},
            # Shadow & Zombie
            {"method": "GET", "path": "/api/v2/internal/debug/config", "status_code": 200, "response_body": json.dumps({"debug_mode": True})},
            {"method": "GET", "path": "/api/v1/legacy/billing/user_101", "request_headers": {"Authorization": "Bearer tok_customer_101"}, "status_code": 200},
        ]
        for evt in events:
            assert client.post("/api/v1/ingest", json=evt).status_code == 200

        overview = client.get("/api/v1/overview").json()
        assert overview["total_requests"] == 7
        assert overview["total_alerts"] >= 5

        traffic = client.get("/api/v1/traffic").json()
        assert traffic["count"] == 7

        bola = client.get("/api/v1/bola").json()
        assert bola["total_bola_alerts"] >= 1
        assert bola["total_bopla_alerts"] == 1

        bfla = client.get("/api/v1/bfla").json()
        assert bfla["total_bfla_alerts"] >= 1

        shadow = client.get("/api/v1/shadow-apis").json()
        assert shadow["shadow_count"] == 1
        assert shadow["zombie_count"] == 1

        inventory = client.get("/api/v1/inventory").json()
        assert inventory["count"] == 7

        reports = client.get("/api/v1/reports").json()
        assert len(reports["owasp_breakdown"]) >= 4

        logs = client.get("/api/v1/logs").json()
        assert len(logs["alerts"]) >= 5

        # Resolve first alert
        first_id = logs["alerts"][0]["id"]
        res_resp = client.post(f"/api/v1/alerts/{first_id}/resolve")
        assert res_resp.status_code == 200
        assert res_resp.json()["status"] == "RESOLVED"

        # Settings read & update
        settings = client.put("/api/v1/settings", json={"enforcement_mode": "enforce", "rate_limit_rpm": 25}).json()
        assert settings["enforcement_mode"] == "enforce"
        assert settings["rate_limit_rpm"] == 25
