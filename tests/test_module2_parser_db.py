"""Tests for Module 2: Traffic Parser, PII Data Masking, FastAPI Ingest, and SQLite persistence."""

import json
from pathlib import Path
from fastapi.testclient import TestClient

from backend.main import create_backend_app


def test_ingest_parses_normalizes_masks_pii_and_persists_to_sqlite(tmp_path: Path) -> None:
    db_file = tmp_path / "test_sentinel.db"
    app = create_backend_app(db_path=db_file)

    with TestClient(app) as client:
        raw_event = {
            "source": "windows-sidecar",
            "method": "GET",
            "path": "/api/v2/billing/user_102",
            "request_headers": {
                "Authorization": "Bearer tok_customer_101",
                "User-Agent": "pytest-client",
            },
            "status_code": 200,
            "response_body": json.dumps(
                {
                    "billing_id": "bill_102",
                    "owner_id": "user_102",
                    "card_number": "5500-6677-8899-1010",
                    "upi_id": "priya@mockupi",
                    "gst_number": "19XYZAB5678K1Z2",
                    "billing_email": "priya.verma@example.local",
                    "billing_phone": "+91-9123456789",
                    "last_invoice_amount": 13800.0,
                }
            ),
            "sidecar_overhead_ms": 0.21,
        }

        ingest_resp = client.post("/api/v1/ingest", json=raw_event)
        assert ingest_resp.status_code == 200
        data = ingest_resp.json()
        assert data["normalized_path"] == "/api/v2/billing/{user_id}"
        assert data["caller_id"] == "user_101"
        assert data["caller_role"] == "customer"
        assert data["object_id"] == "user_102"
        assert data["pii_redacted_count"] >= 6

        # Verify SQLite persistence and that raw PII never leaked into stored logs
        traffic_resp = client.get("/api/v1/traffic")
        assert traffic_resp.status_code == 200
        items = traffic_resp.json()["items"]
        assert len(items) == 1
        stored = items[0]
        assert stored["request_headers"]["Authorization"] == "Bearer ***101"
        assert stored["response_body"]["card_number"] == "****-****-****-1010"
        assert stored["response_body"]["upi_id"] == "***REDACTED***"
        assert stored["response_body"]["gst_number"] == "***REDACTED***"
        assert stored["response_body"]["billing_email"] == "p***@example.local"
        assert stored["response_body"]["billing_phone"] == "+91-******6789"
        assert stored["response_body"]["last_invoice_amount"] == 13800.0

        overview = client.get("/api/v1/overview").json()
        assert overview["total_requests"] == 1
        assert overview["pii_fields_masked"] >= 6


def test_parser_handles_raw_rust_http_head_format(tmp_path: Path) -> None:
    db_file = tmp_path / "test_rust_head.db"
    app = create_backend_app(db_path=db_file)

    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/ingest",
            json={
                "source": "rust-sidecar",
                "raw_request_head": "GET /api/v2/orders/ord_5001 HTTP/1.1",
                "request_headers": {"X-User-Id": "user_101", "X-User-Role": "customer"},
                "status_code": 200,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["method"] == "GET"
        assert body["normalized_path"] == "/api/v2/orders/{order_id}"
        assert body["object_id"] == "ord_5001"
