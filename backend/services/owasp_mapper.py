"""OWASP API Security Top 10 (2023/2026) classification helper."""

from __future__ import annotations

OWASP_API_TOP_10 = {
    "BOLA": {
        "code": "API1:2023",
        "name": "Broken Object Level Authorization",
        "label": "API1:2023 - Broken Object Level Authorization",
    },
    "BROKEN_AUTH": {
        "code": "API2:2023",
        "name": "Broken Authentication",
        "label": "API2:2023 - Broken Authentication",
    },
    "BOPLA": {
        "code": "API3:2023",
        "name": "Broken Object Property Level Authorization",
        "label": "API3:2023 - Broken Object Property Level Authorization",
    },
    "RATE_LIMIT": {
        "code": "API4:2023",
        "name": "Unrestricted Resource Consumption",
        "label": "API4:2023 - Unrestricted Resource Consumption",
    },
    "BFLA": {
        "code": "API5:2023",
        "name": "Broken Function Level Authorization",
        "label": "API5:2023 - Broken Function Level Authorization",
    },
    "SHADOW_API": {
        "code": "API9:2023",
        "name": "Improper Inventory Management",
        "label": "API9:2023 - Improper Inventory Management (Shadow API)",
    },
    "ZOMBIE_API": {
        "code": "API9:2023",
        "name": "Improper Inventory Management",
        "label": "API9:2023 - Improper Inventory Management (Zombie API)",
    },
    "BEHAVIORAL": {
        "code": "API1:2023 / Behavioral",
        "name": "Behavioral Authorization Anomaly",
        "label": "API1:2023 / Behavioral Authorization Anomaly",
    },
}


def get_owasp_label(alert_type: str) -> str:
    entry = OWASP_API_TOP_10.get(alert_type)
    return entry["label"] if entry else "API10:2023 - Unsafe Consumption / General"
