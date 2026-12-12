# Project Architecture – API Sentinel

## 1. High-Level Pipeline

```text
[Authorized Client / Safe Traffic Generator]
                   |
                   v  (HTTP on 127.0.0.1:8080)
[Module 1: Traffic Interceptor & Active Enforcement]
  - Linux: Rust + aya-ebpf sock_ops probe
  - Windows: Python Sidecar Proxy (< 5 ms overhead)
  - Modes: monitor (passive) | enforce (403/429 blocking)
         |                              |
         | (Forwarded clean HTTP)       | (Async telemetry JSON)
         v                              v
[NovaCart Lab App :8001]     [FastAPI Backend :8010]
  - Official OpenAPI Spec      |-- Module 2: Traffic Parser & PII Masking
  - Vulnerable BOLA/BFLA       |-- Module 3: BOLA & BOPLA Engine
  - Shadow & Zombie APIs       |-- Module 4: BFLA Engine (RBAC Matrix)
                               |-- Module 5: Shadow/Zombie Discovery + OpenAPI Gen
                               |-- Module 6: Behavioral Risk & Rate Limiting
                               |-- SQLite DB (backend/sentinel.db)
                                        |
                                        v  (REST JSON)
                             [Module 7: React SOC Dashboard :5173]
```

## 2. SQLite Schema (`backend/database.py`)

- `traffic_logs`: Stores normalized routes, caller ID/role, object ID/type, masked headers & JSON bodies, PII redaction count, latency metrics, and enforcement verdict.
- `alerts`: Stores BOLA, BOPLA, BFLA, SHADOW_API, ZOMBIE_API, RATE_LIMIT, and BEHAVIORAL detections mapped to OWASP API Top 10.
- `endpoints_inventory`: Tracks unique `(method, normalized_path)` pairs classified as `OFFICIAL`, `SHADOW`, or `ZOMBIE` along with merged runtime JSON schemas.
- `user_object_map`: Maps `caller_id` ↔ `(object_type, object_id)` ownership learned from object creation and legitimate responses.
- `settings`: Stores runtime `enforcement_mode`, `rate_limit_rpm`, `pii_masking_enabled`, `blocked_users`, and `blocked_paths`.

## 3. Security Controls Built into the Architecture

1. **Loopback-Only Enforcement:** `assert_localhost_url()` blocks any host outside `127.0.0.1`, `localhost`, and `::1`.
2. **Proxy Isolation (`trust_env=False`):** Local HTTP clients never leak lab traffic through system HTTP proxies.
3. **Automatic PII Redaction:** Sensitive fields (`card_number`, `billing_email`, `billing_phone`, `upi_id`, `gst_number`, `Authorization`) are masked before storage or UI delivery.
