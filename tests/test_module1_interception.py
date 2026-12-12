"""Tests for Module 1: Traffic Interception, Localhost Guard, Enforcement Mode, and <5ms SLA."""

import httpx
import pytest
from fastapi.testclient import TestClient

from interceptor_sidecar.sidecar_proxy import SidecarConfig, assert_localhost_url, create_sidecar_app
from lab_target_app.app import app as lab_app, reset_store


def setup_function() -> None:
    reset_store()


def test_localhost_scope_guard_blocks_external_targets() -> None:
    assert assert_localhost_url("http://127.0.0.1:8001") == "http://127.0.0.1:8001"
    with pytest.raises(ValueError, match="SECURITY BLOCK"):
        assert_localhost_url("https://example.com/api")
    with pytest.raises(ValueError, match="SECURITY BLOCK"):
        assert_localhost_url("http://8.8.8.8:80")


def test_sidecar_passive_capture_and_under_5ms_performance_audit() -> None:
    config = SidecarConfig(upstream_url="http://127.0.0.1:8001", ingest_url=None, mode="monitor")
    sidecar = create_sidecar_app(config, upstream_transport=httpx.ASGITransport(app=lab_app))

    with TestClient(sidecar) as client:
        # Warm-up request
        warm = client.get("/api/v2/products")
        assert warm.status_code == 200
        assert warm.headers["X-API-Sentinel"] == "MONITORED"

        # Performance audit across 40 requests
        for _ in range(40):
            resp = client.get(
                "/api/v2/billing/user_101",
                headers={"Authorization": "Bearer tok_customer_101"},
            )
            assert resp.status_code == 200

        metrics = client.get("/__sentinel/metrics").json()
        assert metrics["total_requests"] == 41
        assert metrics["blocked_requests"] == 0
        assert metrics["avg_sidecar_overhead_ms"] < 5.0
        assert metrics["under_5ms_sla"] is True

        events = client.get("/__sentinel/events?limit=5").json()
        assert events["count"] == 5
        assert events["events"][-1]["path"] == "/api/v2/billing/user_101"
        assert events["events"][-1]["status_code"] == 200


def test_sidecar_active_enforcement_blocks_bopla_and_blocked_users() -> None:
    config = SidecarConfig(upstream_url="http://127.0.0.1:8001", ingest_url=None, mode="monitor")
    sidecar = create_sidecar_app(config, upstream_transport=httpx.ASGITransport(app=lab_app))

    with TestClient(sidecar) as client:
        # Switch to enforce mode and add blocked user
        mode_resp = client.post(
            "/__sentinel/mode",
            json={"mode": "enforce", "blocked_users": ["user_999"], "blocked_paths": []},
        )
        assert mode_resp.status_code == 200
        assert mode_resp.json()["mode"] == "enforce"

        # 1. BOPLA attempt (modifying restricted 'role' & 'wallet_balance') gets blocked (403)
        bopla_resp = client.patch(
            "/api/v2/users/user_101",
            headers={"Authorization": "Bearer tok_customer_101"},
            json={"role": "admin", "wallet_balance": 99999},
        )
        assert bopla_resp.status_code == 403
        assert bopla_resp.headers["X-API-Sentinel"] == "BLOCKED"
        assert "BOPLA violation blocked" in bopla_resp.json()["reason"]

        # 2. Safe profile update ('name') is allowed
        safe_patch = client.patch(
            "/api/v2/users/user_101",
            headers={"Authorization": "Bearer tok_customer_101"},
            json={"name": "Aarav S."},
        )
        assert safe_patch.status_code == 200
        assert safe_patch.json()["name"] == "Aarav S."

        # 3. Explicitly blocked caller is rejected
        blocked_user_resp = client.get(
            "/api/v2/products",
            headers={"X-User-Id": "user_999"},
        )
        assert blocked_user_resp.status_code == 403
