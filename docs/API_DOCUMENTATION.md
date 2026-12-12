# API Documentation – API Sentinel Backend (`http://127.0.0.1:8010`)

## Ingestion & Health

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Health check and SQLite row counts |
| `POST` | `/api/v1/ingest` | Ingest raw HTTP exchange from Sidecar/eBPF, mask PII, run all 4 detection engines |

## SOC Dashboard Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/overview` | Executive KPIs, severity counts, caller risk scores, recent alerts |
| `GET` | `/api/v1/traffic` | Query masked HTTP logs (`?method=GET&blocked_only=true&limit=100`) |
| `GET` | `/api/v1/alerts` | List alerts (`?alert_type=BOLA&severity=CRITICAL`) |
| `POST` | `/api/v1/alerts/{id}/resolve` | Mark an alert `RESOLVED` in SQLite |
| `GET` | `/api/v1/bola` | BOLA & BOPLA alerts + learned `user_object_map` |
| `GET` | `/api/v1/bfla` | BFLA alerts + OpenAPI role-permission matrix |
| `GET` | `/api/v1/shadow-apis` | Shadow/Zombie endpoints + auto-generated runtime OpenAPI 3.0.3 JSON |
| `GET` | `/api/v1/inventory` | Full API Endpoint Inventory with inferred schemas |
| `GET` | `/api/v1/reports` | Security Posture Score & OWASP API Top 10 breakdown |
| `GET` | `/api/v1/logs` | Active blocked events and alert audit log |
| `GET` | `/api/v1/settings` | Read current security policy & enforcement settings |
| `PUT` | `/api/v1/settings` | Update policy in SQLite and sync live to Sidecar (`127.0.0.1:8080/__sentinel/mode`) |
| `POST` | `/api/v1/simulate` | Trigger safe localhost attack simulation (`?burst=16`) |

## Sidecar Control Endpoints (`http://127.0.0.1:8080`)

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/__sentinel/metrics` | Latency SLA (`avg_sidecar_overhead_ms`, `under_5ms_sla`) & block counts |
| `GET` | `/__sentinel/events` | Recent raw intercepted events buffer |
| `POST` | `/__sentinel/mode` | Switch between `monitor` and `enforce` modes dynamically |
