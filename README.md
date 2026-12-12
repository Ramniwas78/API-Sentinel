# API Sentinel – Runtime BOLA & Shadow API Detection Engine

**Domain:** Zero-Trust API Security, API Security Posture Management (ASPM), & OWASP API Top 10 Runtime Defense

API Sentinel is a full-stack cybersecurity platform built for authorized local API security testing and runtime threat detection. It intercepts localhost HTTP/REST traffic from an intentionally vulnerable e-commerce microservice (`NovaCart`), redacts PII automatically, detects **BOLA**, **BOPLA**, **BFLA**, **Shadow/Zombie APIs**, and **Bot/Rate-Limit abuse**, and visualizes every threat mapped to the **OWASP API Security Top 10** in a dark SOC-style React dashboard.

---

## Key Capabilities

- **Module 1 – Traffic Interception & Enforcement (`interceptor_rust_ebpf/`, `interceptor_sidecar/`):**
  - Linux kernel `aya-ebpf` (`sock_ops`) + Rust userspace agent (`interceptor_rust_ebpf/`).
  - Cross-platform Windows-ready Local Sidecar Proxy (`127.0.0.1:8080` → `127.0.0.1:8001`) with `< 5 ms` latency overhead and Passive Monitor / Active Enforcement modes.
- **Module 2 – Traffic Parser & PII Data Masking (`backend/services/traffic_parser.py`):**
  - Normalizes dynamic REST routes (e.g., `/api/v2/billing/user_102` → `/api/v2/billing/{user_id}`), extracts caller identity/role and object IDs, and masks emails, payment cards, phone numbers, UPI/GST fields, and Bearer tokens before persistence.
- **Module 3 – BOLA & BOPLA Engine (`backend/services/bola_engine.py`):**
  - Dynamically maps `user_object_map` ownership in SQLite and catches cross-user object access (`API1:2023`) and restricted property tampering (`API3:2023`).
- **Module 4 – BFLA Engine (`backend/services/bfla_engine.py`):**
  - Enforces role-vs-endpoint permissions against the official OpenAPI contract (`API5:2023`).
- **Module 5 – Shadow & Zombie API Discovery (`backend/services/shadow_api_engine.py`):**
  - Auto-generates OpenAPI 3.0.3 schemas from observed traffic and flags undocumented Shadow APIs and deprecated v1 Zombie APIs (`API9:2023`).
- **Module 6 – Behavioral Authorization & Rate Limiting (`backend/services/behavioral_engine.py`):**
  - Detects bot bursts (`API4:2023`), object-ID enumeration sweeps, and computes per-caller risk scores (`0–100`).
- **Module 7 – React SOC Threat Dashboard (`frontend/`):**
  - 9 live views: Overview, Live API Traffic, BOLA Detection, BFLA Detection, Shadow API Discovery, Vulnerability Reports, API Endpoint Inventory, Security Logs, and Settings.

---

## Localhost-Only Security Scope

> **IMPORTANT:** All components bind strictly to `127.0.0.1` (`localhost`). Non-localhost targets are rejected by `assert_localhost_url()` and the eBPF loopback filter. Never use this tool against external IPs or third-party systems.

---

## Quick Start (Local Lab)

```powershell
# 1. Activate Python venv & run automated tests
.\.venv\Scripts\python.exe -m pytest tests/ -v

# 2. Terminal 1: Start Vulnerable E-Commerce Lab (127.0.0.1:8001)
.\.venv\Scripts\python.exe -m uvicorn lab_target_app.app:app --host 127.0.0.1 --port 8001

# 3. Terminal 2: Start API-Sentinel Backend (127.0.0.1:8010)
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8010

# 4. Terminal 3: Start Local Sidecar Interceptor (127.0.0.1:8080)
.\.venv\Scripts\python.exe -m uvicorn interceptor_sidecar.sidecar_proxy:app --host 127.0.0.1 --port 8080

# 5. Terminal 4: Run Safe Localhost Attack Simulation
.\.venv\Scripts\python.exe -m interceptor_sidecar.safe_traffic_generator --url http://127.0.0.1:8080 --burst 16

# 6. Terminal 5: Start React SOC Dashboard (requires Node.js LTS)
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173` in your browser.

---

## Documentation Index

- [Installation Guide](docs/INSTALLATION_GUIDE.md)
- [Project Architecture](docs/PROJECT_ARCHITECTURE.md)
- [API Documentation](docs/API_DOCUMENTATION.md)
- [Vulnerability Testing Guide](docs/VULNERABILITY_TESTING_GUIDE.md)
- [Screenshots Guide](docs/SCREENSHOTS_GUIDE.md)
- [Final Project Report](docs/FINAL_PROJECT_REPORT.md)
