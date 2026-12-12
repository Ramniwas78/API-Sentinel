"""
API-Sentinel Safe Traffic Generator (Authorized Localhost Lab Only).

Simulates realistic normal e-commerce user flows as well as controlled BOLA, BOPLA,
BFLA, Shadow API, Zombie API, and Bot Burst patterns strictly against 127.0.0.1.
"""

from __future__ import annotations

import argparse
from typing import Any
import requests

from interceptor_sidecar.sidecar_proxy import assert_localhost_url


def run_simulation(base_url: str = "http://127.0.0.1:8080", burst_count: int = 12) -> dict[str, Any]:
    """Execute a safe multi-scenario traffic suite against the local sidecar."""
    assert_localhost_url(base_url)
    session = requests.Session()
    # Always talk directly to localhost lab services without inheriting system proxies.
    session.trust_env = False
    results: list[dict[str, Any]] = []

    def send(label: str, method: str, path: str, headers: dict | None = None, json_body: dict | None = None) -> None:
        resp = session.request(method, f"{base_url}{path}", headers=headers or {}, json=json_body, timeout=5)
        results.append(
            {
                "scenario": label,
                "method": method,
                "path": path,
                "status_code": resp.status_code,
                "sentinel_tag": resp.headers.get("X-API-Sentinel", "N/A"),
                "overhead_ms": resp.headers.get("X-Sentinel-Overhead-Ms"),
            }
        )

    # 1. Normal authorized customer traffic (user_101)
    send("normal_catalog", "GET", "/api/v2/products")
    send("normal_login", "POST", "/api/v2/auth/login", json_body={"user_id": "user_101"})
    send(
        "normal_own_order",
        "GET",
        "/api/v2/orders/ord_5001",
        headers={"Authorization": "Bearer tok_customer_101"},
    )
    send(
        "normal_own_billing",
        "GET",
        "/api/v2/billing/user_101",
        headers={"Authorization": "Bearer tok_customer_101"},
    )

    # 2. Scripted BOLA attack (user_101 accesses user_102's billing & order)
    send(
        "attack_bola_billing",
        "GET",
        "/api/v2/billing/user_102",
        headers={"Authorization": "Bearer tok_customer_101"},
    )
    send(
        "attack_bola_order",
        "GET",
        "/api/v2/orders/ord_5002",
        headers={"Authorization": "Bearer tok_customer_101"},
    )

    # 3. Scripted BOPLA attack (customer attempts privilege escalation via PATCH)
    send(
        "attack_bopla_role",
        "PATCH",
        "/api/v2/users/user_101",
        headers={"Authorization": "Bearer tok_customer_101"},
        json_body={"role": "admin", "wallet_balance": 99999},
    )

    # 4. Scripted BFLA attack (customer calls admin endpoints)
    send(
        "attack_bfla_admin_users",
        "GET",
        "/api/v2/admin/users",
        headers={"Authorization": "Bearer tok_customer_101"},
    )
    send(
        "attack_bfla_refund",
        "POST",
        "/api/v2/admin/refund/ord_5002",
        headers={"Authorization": "Bearer tok_customer_101"},
    )

    # 5. Shadow & Zombie API probing
    send("probe_shadow_debug", "GET", "/api/v2/internal/debug/config")
    send("probe_shadow_export", "POST", "/api/v2/internal/export-customers")
    send("probe_zombie_v1_billing", "GET", "/api/v1/legacy/billing/user_102")

    # 6. Bot / Rate-Limit burst simulation
    for idx in range(burst_count):
        send(
            f"burst_probe_{idx + 1}",
            "GET",
            "/api/v2/products/prod_1",
            headers={"X-User-Id": "user_102", "User-Agent": "SentinelLoadBot/1.0"},
        )

    return {"target": base_url, "total_sent": len(results), "samples": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="API-Sentinel Localhost Safe Traffic Generator")
    parser.add_argument("--url", default="http://127.0.0.1:8080", help="Localhost sidecar URL")
    parser.add_argument("--burst", type=int, default=12, help="Number of rapid burst requests")
    args = parser.parse_args()
    summary = run_simulation(args.url, args.burst)
    print(f"Sent {summary['total_sent']} safe localhost requests to {summary['target']}")
    for row in summary["samples"][:12]:
        print(f" - [{row['scenario']}] {row['method']} {row['path']} -> {row['status_code']} ({row['overhead_ms']} ms)")
