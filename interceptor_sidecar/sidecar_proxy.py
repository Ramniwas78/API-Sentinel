"""
API-Sentinel Module 1: Localhost Sidecar Traffic Interceptor & Enforcement Proxy.

Provides Windows/cross-platform parity for the Linux Rust+eBPF kernel sniffer:
- Strict localhost-only scope enforcement (127.0.0.1 / localhost).
- Passive Monitoring Mode (default) and Active Enforcement Mode (drops policy violations).
- Sub-5ms sidecar overhead measurement via pooled async HTTP forwarding and async telemetry queue.
"""

from __future__ import annotations

import asyncio
from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import time
from typing import Any, Deque, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, Request, Response
import httpx
import uvicorn

ALLOWED_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
SENSITIVE_PATCH_PROPERTIES = {"role", "wallet_balance", "is_admin", "permissions"}


def assert_localhost_url(url: str) -> str:
    """Reject any non-localhost URL to enforce authorized lab-only scope."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_LOCAL_HOSTS:
        raise ValueError(
            f"SECURITY BLOCK: Target host '{host}' is outside authorized localhost scope."
        )
    return url


@dataclass
class SidecarConfig:
    upstream_url: str = "http://127.0.0.1:8001"
    ingest_url: Optional[str] = "http://127.0.0.1:8010/api/v1/ingest"
    mode: str = "monitor"  # "monitor" | "enforce"
    blocked_users: set[str] = field(default_factory=set)
    blocked_paths: set[str] = field(default_factory=set)
    rate_limit_rpm: int = 15
    max_events_buffer: int = 200

    def validate(self) -> None:
        assert_localhost_url(self.upstream_url)
        if self.ingest_url:
            assert_localhost_url(self.ingest_url)
        if self.mode not in {"monitor", "enforce"}:
            raise ValueError("mode must be 'monitor' or 'enforce'")


def _extract_caller_hint(headers: dict[str, str]) -> str:
    lower = {k.lower(): v for k, v in headers.items()}
    if "x-user-id" in lower:
        return lower["x-user-id"]
    auth = lower.get("authorization", "")
    if auth.startswith("Bearer tok_"):
        parts = auth.removeprefix("Bearer tok_").split("_")
        if len(parts) >= 2:
            return f"user_{parts[-1]}"
    return "anonymous"


def create_sidecar_app(
    config: Optional[SidecarConfig] = None,
    upstream_transport: Optional[httpx.AsyncBaseTransport] = None,
) -> FastAPI:
    cfg = config or SidecarConfig()
    cfg.validate()

    events_buffer: Deque[dict[str, Any]] = deque(maxlen=cfg.max_events_buffer)
    overhead_samples_ms: Deque[float] = deque(maxlen=500)
    telemetry_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1000)
    rate_windows: dict[str, Deque[float]] = {}

    state: dict[str, Any] = {
        "client": None,
        "ingest_client": None,
        "worker_task": None,
        "total_requests": 0,
        "blocked_requests": 0,
    }

    async def telemetry_worker() -> None:
        while True:
            event = await telemetry_queue.get()
            try:
                if cfg.ingest_url and state["ingest_client"] is not None:
                    await state["ingest_client"].post(cfg.ingest_url, json=event, timeout=1.5)
            except Exception:
                # Backend may be offline during standalone Module 1 tests; never fail target traffic.
                pass
            finally:
                telemetry_queue.task_done()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        state["client"] = httpx.AsyncClient(
            base_url=cfg.upstream_url,
            timeout=10.0,
            transport=upstream_transport,
            trust_env=False,
        )
        state["ingest_client"] = httpx.AsyncClient(timeout=2.0, trust_env=False)
        state["worker_task"] = asyncio.create_task(telemetry_worker())
        try:
            yield
        finally:
            if state["worker_task"]:
                state["worker_task"].cancel()
            if state["client"]:
                await state["client"].aclose()
            if state["ingest_client"]:
                await state["ingest_client"].aclose()

    sidecar_app = FastAPI(title="API-Sentinel Local Sidecar", lifespan=lifespan)
    sidecar_app.state.config = cfg
    sidecar_app.state.events_buffer = events_buffer
    sidecar_app.state.overhead_samples_ms = overhead_samples_ms

    @sidecar_app.get("/__sentinel/metrics")
    def get_metrics() -> dict[str, Any]:
        samples = list(overhead_samples_ms)
        avg_ms = round(sum(samples) / len(samples), 3) if samples else 0.0
        max_ms = round(max(samples), 3) if samples else 0.0
        return {
            "mode": cfg.mode,
            "upstream_url": cfg.upstream_url,
            "ingest_url": cfg.ingest_url,
            "total_requests": state["total_requests"],
            "blocked_requests": state["blocked_requests"],
            "avg_sidecar_overhead_ms": avg_ms,
            "max_sidecar_overhead_ms": max_ms,
            "under_5ms_sla": avg_ms < 5.0,
        }

    @sidecar_app.get("/__sentinel/events")
    def get_captured_events(limit: int = 50) -> dict[str, Any]:
        items = list(events_buffer)[-limit:]
        return {"count": len(items), "events": items}

    @sidecar_app.post("/__sentinel/mode")
    async def set_mode(request: Request) -> dict[str, Any]:
        body = await request.json()
        new_mode = body.get("mode")
        if new_mode not in {"monitor", "enforce"}:
            return {"error": "mode must be 'monitor' or 'enforce'"}
        cfg.mode = new_mode
        if "blocked_users" in body:
            cfg.blocked_users = set(body["blocked_users"])
        if "blocked_paths" in body:
            cfg.blocked_paths = set(body["blocked_paths"])
        if "rate_limit_rpm" in body and int(body["rate_limit_rpm"]) >= 1:
            cfg.rate_limit_rpm = int(body["rate_limit_rpm"])
        return {
            "mode": cfg.mode,
            "blocked_users": sorted(cfg.blocked_users),
            "blocked_paths": sorted(cfg.blocked_paths),
            "rate_limit_rpm": cfg.rate_limit_rpm,
        }

    @sidecar_app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    )
    async def intercept_and_forward(full_path: str, request: Request) -> Response:
        t0 = time.perf_counter()
        state["total_requests"] += 1

        path = f"/{full_path}" if not full_path.startswith("/") else full_path
        query = request.url.query
        raw_req_body = await request.body()
        req_headers = dict(request.headers)
        caller_hint = _extract_caller_hint(req_headers)

        # Evaluate active enforcement rules before forwarding upstream
        block_reason: Optional[str] = None
        block_status = 403
        if cfg.mode == "enforce":
            now_epoch = time.time()
            win = rate_windows.setdefault(caller_hint, deque())
            while win and now_epoch - win[0] > 60.0:
                win.popleft()
            win.append(now_epoch)

            if caller_hint in cfg.blocked_users:
                block_reason = f"Caller '{caller_hint}' is blocked by active security policy."
            elif path in cfg.blocked_paths:
                block_reason = f"Endpoint '{path}' is blocked by active policy."
            elif len(win) > cfg.rate_limit_rpm:
                block_status = 429
                block_reason = (
                    f"Rate limit exceeded for '{caller_hint}' "
                    f"({len(win)} req/min > {cfg.rate_limit_rpm} limit)."
                )
            elif (
                path.startswith("/api/v2/admin/")
                and not req_headers.get("authorization", "").startswith("Bearer tok_admin_")
                and req_headers.get("x-user-role", "").lower() != "admin"
            ):
                block_reason = (
                    f"BFLA violation blocked: non-admin caller '{caller_hint}' "
                    f"cannot access admin endpoint '{path}'."
                )
            elif request.method == "PATCH" and path.startswith("/api/v2/users/") and raw_req_body:
                try:
                    payload_json = json.loads(raw_req_body.decode("utf-8"))
                    if isinstance(payload_json, dict):
                        forbidden_keys = sorted(
                            set(payload_json.keys()) & SENSITIVE_PATCH_PROPERTIES
                        )
                        if forbidden_keys:
                            block_reason = (
                                "BOPLA violation blocked: restricted property modification "
                                f"attempted ({', '.join(forbidden_keys)})."
                            )
                except Exception:
                    pass

        t1 = time.perf_counter()

        if block_reason:
            state["blocked_requests"] += 1
            blocked_payload = json.dumps(
                {
                    "blocked_by": "API-Sentinel",
                    "mode": "enforce",
                    "reason": block_reason,
                    "owasp_category": "API3:2023 / Policy Enforcement",
                }
            ).encode("utf-8")
            overhead_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            overhead_samples_ms.append(overhead_ms)
            event = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source": "windows-sidecar",
                "method": request.method,
                "path": path,
                "query": query,
                "request_headers": req_headers,
                "request_body": raw_req_body.decode("utf-8", errors="replace"),
                "status_code": block_status,
                "response_headers": {"content-type": "application/json"},
                "response_body": blocked_payload.decode("utf-8"),
                "blocked": True,
                "block_reason": block_reason,
                "sidecar_overhead_ms": overhead_ms,
                "upstream_latency_ms": 0.0,
            }
            events_buffer.append(event)
            if not telemetry_queue.full():
                telemetry_queue.put_nowait(event)
            return Response(
                content=blocked_payload,
                status_code=block_status,
                media_type="application/json",
                headers={"X-API-Sentinel": "BLOCKED", "X-Sentinel-Overhead-Ms": str(overhead_ms)},
            )

        # Forward to authorized localhost upstream
        forward_headers = {
            k: v for k, v in req_headers.items() if k.lower() not in {"host", "content-length"}
        }
        target_path = f"{path}?{query}" if query else path

        t_up_start = time.perf_counter()
        upstream_resp = await state["client"].request(
            method=request.method,
            url=target_path,
            headers=forward_headers,
            content=raw_req_body,
        )
        t_up_end = time.perf_counter()

        resp_headers = {
            k: v
            for k, v in upstream_resp.headers.items()
            if k.lower() not in {"content-length", "transfer-encoding", "content-encoding"}
        }

        t2 = time.perf_counter()
        overhead_ms = round(((t1 - t0) + (t2 - t_up_end)) * 1000.0, 3)
        upstream_ms = round((t_up_end - t_up_start) * 1000.0, 3)
        overhead_samples_ms.append(overhead_ms)

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "windows-sidecar",
            "method": request.method,
            "path": path,
            "query": query,
            "request_headers": req_headers,
            "request_body": raw_req_body.decode("utf-8", errors="replace"),
            "status_code": upstream_resp.status_code,
            "response_headers": dict(upstream_resp.headers),
            "response_body": upstream_resp.text,
            "blocked": False,
            "block_reason": None,
            "sidecar_overhead_ms": overhead_ms,
            "upstream_latency_ms": upstream_ms,
        }
        events_buffer.append(event)
        if not telemetry_queue.full():
            telemetry_queue.put_nowait(event)

        resp_headers["X-API-Sentinel"] = "MONITORED"
        resp_headers["X-Sentinel-Overhead-Ms"] = str(overhead_ms)
        return Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            headers=resp_headers,
        )

    return sidecar_app


app = create_sidecar_app()

if __name__ == "__main__":
    uvicorn.run("interceptor_sidecar.sidecar_proxy:app", host="127.0.0.1", port=8080, reload=False)
