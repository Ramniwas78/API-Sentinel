"""Pydantic schemas for API-Sentinel ingestion, parsing, and responses."""

from __future__ import annotations

from typing import Any, Optional
from pydantic import BaseModel, Field


class RawTrafficEvent(BaseModel):
    timestamp: Optional[str] = None
    source: str = "windows-sidecar"
    method: str = "GET"
    path: str = "/"
    query: str = ""
    raw_request_head: Optional[str] = None
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body: Optional[Any] = None
    status_code: int = 200
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body: Optional[Any] = None
    blocked: bool = False
    block_reason: Optional[str] = None
    sidecar_overhead_ms: float = 0.0
    upstream_latency_ms: float = 0.0


class ParsedTrafficRecord(BaseModel):
    timestamp: str
    source: str
    method: str
    raw_path: str
    normalized_path: str
    query: str
    caller_id: str
    caller_role: str
    object_type: Optional[str] = None
    object_id: Optional[str] = None
    status_code: int
    request_headers: dict[str, str]
    request_json: Any = None
    response_json: Any = None
    pii_redacted_count: int = 0
    sidecar_overhead_ms: float = 0.0
    upstream_latency_ms: float = 0.0
    blocked: bool = False
    block_reason: Optional[str] = None
