# Screenshots & Portfolio Demo Guide

When preparing screenshots for your GitHub README or job interview presentation, capture the following 9 views from `http://127.0.0.1:5173` after running the simulation:

1. **Overview (`01_overview.png`):** Shows total requests, alert count, PII fields masked, `< 5 ms` sidecar overhead SLA, and caller risk profiles.
2. **Live API Traffic (`02_live_traffic.png`):** Expand a `/api/v2/billing/user_102` row using **Inspect** to highlight masked `card_number`, `billing_email`, and `Authorization` header.
3. **BOLA Detection (`03_bola_detection.png`):** Shows `CRITICAL` BOLA alerts alongside the learned `user_object_map`.
4. **BFLA Detection (`04_bfla_detection.png`):** Shows `CRITICAL` BFLA alerts and the OpenAPI Role-vs-Endpoint Permission Matrix.
5. **Shadow API Discovery (`05_shadow_apis.png`):** Shows discovered Shadow & Zombie APIs plus the auto-generated OpenAPI 3.0.3 schema JSON.
6. **Vulnerability Reports (`06_reports.png`):** Shows the Security Posture Score and OWASP API Security Top 10 mapping table.
7. **API Endpoint Inventory (`07_inventory.png`):** Shows `OFFICIAL`, `SHADOW`, and `ZOMBIE` classifications with hit counts.
8. **Security Logs (`08_security_logs.png`):** Switch to Enforcement Mode, re-run the simulation, and capture `403`/`429` blocked events.
9. **Settings (`09_settings.png`):** Shows Enforcement Mode toggle, Rate Limit RPM, PII Masking toggle, and Sync status.
