"""Unit and vulnerability verification tests for the local NovaCart E-Commerce Lab."""

import json
from pathlib import Path
from fastapi.testclient import TestClient

from lab_target_app.app import app, reset_store

client = TestClient(app)


def setup_function() -> None:
    reset_store()


def test_health_and_products() -> None:
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"

    prod = client.get("/api/v2/products")
    assert prod.status_code == 200
    assert len(prod.json()["items"]) == 3


def test_login_and_intentional_bola_on_billing() -> None:
    login_res = client.post("/api/v2/auth/login", json={"user_id": "user_101"})
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    # user_101 accesses user_102's billing (intentional BOLA in lab app)
    bola_res = client.get(
        "/api/v2/billing/user_102",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert bola_res.status_code == 200
    assert bola_res.json()["owner_id"] == "user_102"


def test_intentional_bfla_on_admin_endpoint() -> None:
    bfla_res = client.get(
        "/api/v2/admin/users",
        headers={"X-User-Id": "user_101", "X-User-Role": "customer"},
    )
    assert bfla_res.status_code == 200
    assert len(bfla_res.json()["users"]) == 4


def test_shadow_and_zombie_endpoints_absent_from_official_contract() -> None:
    spec_path = Path("lab_target_app/openapi_official.json")
    official_paths = json.loads(spec_path.read_text(encoding="utf-8"))["paths"]

    shadow = client.get("/api/v2/internal/debug/config")
    assert shadow.status_code == 200
    assert "/api/v2/internal/debug/config" not in official_paths

    zombie = client.get("/api/v1/legacy/billing/user_101")
    assert zombie.status_code == 200
    assert "/api/v1/legacy/billing/{user_id}" not in official_paths
