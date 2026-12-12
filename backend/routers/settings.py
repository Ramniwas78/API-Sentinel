"""Settings & Active Enforcement Synchronization Router."""

from __future__ import annotations

import json
from typing import Any, Optional
from fastapi import APIRouter, Request
import httpx
from pydantic import BaseModel

from backend.database import get_all_settings, get_connection

router = APIRouter(prefix="/api/v1", tags=["settings"])

SIDECAR_MODE_URL = "http://127.0.0.1:8080/__sentinel/mode"


class SettingsUpdate(BaseModel):
    enforcement_mode: Optional[str] = None
    rate_limit_rpm: Optional[int] = None
    pii_masking_enabled: Optional[bool] = None
    blocked_users: Optional[list[str]] = None
    blocked_paths: Optional[list[str]] = None


def _sync_to_sidecar(settings: dict[str, Any]) -> bool:
    try:
        with httpx.Client(timeout=1.0, trust_env=False) as client:
            resp = client.post(
                SIDECAR_MODE_URL,
                json={
                    "mode": settings["enforcement_mode"],
                    "blocked_users": settings["blocked_users"],
                    "blocked_paths": settings["blocked_paths"],
                    "rate_limit_rpm": settings["rate_limit_rpm"],
                },
            )
            return resp.status_code == 200
    except Exception:
        return False


@router.get("/settings")
def read_settings(request: Request) -> dict[str, Any]:
    with get_connection(request.app.state.db_path) as conn:
        return get_all_settings(conn)


@router.put("/settings")
def update_settings(payload: SettingsUpdate, request: Request) -> dict[str, Any]:
    with get_connection(request.app.state.db_path) as conn:
        if payload.enforcement_mode in {"monitor", "enforce"}:
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES ('enforcement_mode', ?)",
                (payload.enforcement_mode,),
            )
        if payload.rate_limit_rpm is not None and payload.rate_limit_rpm >= 1:
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES ('rate_limit_rpm', ?)",
                (str(payload.rate_limit_rpm),),
            )
        if payload.pii_masking_enabled is not None:
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES ('pii_masking_enabled', ?)",
                ("true" if payload.pii_masking_enabled else "false",),
            )
        if payload.blocked_users is not None:
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES ('blocked_users', ?)",
                (json.dumps(payload.blocked_users),),
            )
        if payload.blocked_paths is not None:
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES ('blocked_paths', ?)",
                (json.dumps(payload.blocked_paths),),
            )
        conn.commit()
        updated = get_all_settings(conn)

    sidecar_synced = _sync_to_sidecar(updated)
    return {**updated, "sidecar_synced": sidecar_synced}
