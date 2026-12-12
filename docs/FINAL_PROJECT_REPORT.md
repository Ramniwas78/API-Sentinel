# Final Project Report – API Sentinel

## 1. Executive Summary
**API Sentinel – Runtime BOLA & Shadow API Detection Engine** addresses business-logic and inventory threats highlighted by the **OWASP API Security Top 10 (2023/2026)** that traditional signature-based WAFs miss. Built around a simulated e-commerce microservice (`NovaCart`), the platform provides low-latency traffic interception (`< 5 ms` sidecar SLA), automatic PII masking, behavioral BOLA/BFLA detection, automated OpenAPI schema inference for Shadow/Zombie APIs, active enforcement blocking, and a 9-view React SOC Threat Dashboard.

## 2. Alignment with Project Roadmap (Weeks 1–4)
- **Week 1 (Interception & Parsing):** Implemented Linux `aya-ebpf` (`sock_ops`) probe + Rust userspace relay, Windows localhost Sidecar Proxy (`127.0.0.1:8080`), and Python HTTP/JSON Traffic Parser (`backend/services/traffic_parser.py`).
- **Week 2 (Discovery & BOLA Heuristics):** Implemented runtime OpenAPI 3.0.3 schema inference, Shadow/Zombie API diffing against `openapi_official.json`, and `user_object_map` BOLA heuristics.
- **Mid-Project Review (Performance Audit & Attack Simulation):** Verified average sidecar overhead at sub-millisecond latency (`< 5 ms` SLA) and validated detection against scripted BOLA/BOPLA/BFLA attacks.
- **Week 3 (Enforcement Mode & Rate Limiting):** Upgraded Sidecar with `enforce` mode blocking BOPLA (`403`), BFLA (`403`), blocklisted callers (`403`), and sliding-window rate limits (`429`).
- **Week 4 (PII Data Masking & OWASP Polish):** Implemented recursive PII redaction prior to SQLite storage and mapped every finding to OWASP API1, API3, API4, API5, and API9 in the React SOC Dashboard.

## 3. Technical Limitations & Engineering Trade-Offs
- **Linux eBPF vs Windows Host:** Kernel-level eBPF (`aya-ebpf`) requires a Linux kernel (`CAP_BPF`/root). On Windows, the Python Sidecar Proxy provides full functional parity for localhost interception, `< 5 ms` overhead measurement, and active blocking.
- **Single-Host Local Lab Scope:** SQLite WAL mode and in-memory sidecar rate windows are optimized for single-node local demonstration and portfolio evaluation.
