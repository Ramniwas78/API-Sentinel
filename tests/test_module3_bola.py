"""Tests for Module 3: BOLA & BOPLA Detection Engine and Mid-Project Attack Simulation."""

import json
from pathlib import Path
from fastapi.testclient import TestClient

from backend.main import create_backend_app


def test_legitimate_owner_billing_and_order_produce_no_bola_alerts(tmp_path: Path) -> None:
    app = create_backend_app(db_path=tmp_path / "bola_clean.db")
    with TestClient(app) as client:
        # user_101 accesses own billing
        r1 = client.post(
            "/api/v1/ingest",
            json={
                "method": "GET",
                "path": "/api/v2/billing/user_101",
                "request_headers": {"Authorization": "Bearer tok_customer_101"},
                "status_code": 200,
                "response_body": json.dumps({"owner_id": "user_101", "billing_id": "bill_101"}),
            },
        )
        assert r1.status_code == 200
        assert r1.json()["alerts_triggered"] == []

        # user_101 accesses own order
        r2 = client.post(
            "/api/v1/ingest",
            json={
                "method": "GET",
                "path": "/api/v2/orders/ord_5001",
                "request_headers": {"Authorization": "Bearer tok_customer_101"},
                "status_code": 200,
                "response_body": json.dumps({"order_id": "ord_5001", "owner_id": "user_101"}),
            },
        )
        assert r2.status_code == 200
        assert r2.json()["alerts_triggered"] == []
        assert client.get("/api/v1/bola").json()["total_bola_alerts"] == 0


def test_cross_user_billing_and_learned_order_ownership_trigger_critical_bola(tmp_path: Path) -> None:
    app = create_backend_app(db_path=tmp_path / "bola_attack.db")
    with TestClient(app) as client:
        # 1. user_102 creates a new order -> ownership learned dynamically
        create_res = client.post(
            "/api/v1/ingest",
            json={
                "method": "POST",
                "path": "/api/v2/orders",
                "request_headers": {"Authorization": "Bearer tok_customer_102"},
                "status_code": 201,
                "response_body": json.dumps({"order_id": "ord_5099", "owner_id": "user_102"}),
            },
        )
        assert create_res.json()["alerts_triggered"] == []

        # 2. user_101 requests ord_5099 (even without owner_id in response) -> BOLA detected via map!
        bola_order = client.post(
            "/api/v1/ingest",
            json={
                "method": "GET",
                "path": "/api/v2/orders/ord_5099",
                "request_headers": {"Authorization": "Bearer tok_customer_101"},
                "status_code": 200,
                "response_body": json.dumps({"order_id": "ord_5099", "total_amount": 4500}),
            },
        )
        alerts = bola_order.json()["alerts_triggered"]
        assert len(alerts) == 1
        assert alerts[0]["alert_type"] == "BOLA"
        assert alerts[0]["severity"] == "CRITICAL"
        assert "API1:2023" in alerts[0]["owasp_category"]

        # 3. user_101 requests user_102's billing -> BOLA detected
        bola_billing = client.post(
            "/api/v1/ingest",
            json={
                "method": "GET",
                "path": "/api/v2/billing/user_102",
                "request_headers": {"Authorization": "Bearer tok_customer_101"},
                "status_code": 200,
                "response_body": json.dumps({"billing_id": "bill_102", "owner_id": "user_102"}),
            },
        )
        assert len(bola_billing.json()["alerts_triggered"]) == 1

        bola_view = client.get("/api/v1/bola").json()
        assert bola_view["total_bola_alerts"] == 2
        assert len(bola_view["user_object_map"]) >= 2


def test_bopla_property_tampering_detected(tmp_path: Path) -> None:
    app = create_backend_app(db_path=tmp_path / "bopla_test.db")
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/ingest",
            json={
                "method": "PATCH",
                "path": "/api/v2/users/user_101",
                "request_headers": {"Authorization": "Bearer tok_customer_101"},
                "request_body": json.dumps({"role": "admin", "wallet_balance": 99999}),
                "status_code": 200,
            },
        )
        alerts = resp.json()["alerts_triggered"]
        assert len(alerts) == 1
        assert alerts[0]["alert_type"] == "BOPLA"
        assert "API3:2023" in alerts[0]["owasp_category"]
