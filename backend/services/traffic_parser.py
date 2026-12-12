"""
Module 2: HTTP Traffic Parser & Automatic PII Data Masking Engine.

Responsibilities:
1. Reconstruct structured HTTP/REST request and response payloads from sidecar/eBPF events.
2. Normalize dynamic path segments (e.g., /api/v2/orders/ord_5001 -> /api/v2/orders/{order_id}).
3. Extract caller identity, role, target object type, and object ID.
4. Automatically redact PII (emails, phone numbers, card numbers, tokens, secrets)
   before persisting or forwarding data to the dashboard.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any, Optional, Tuple

from backend.models import ParsedTrafficRecord, RawTrafficEvent

TOKEN_DIRECTORY = {
    "tok_customer_101": ("user_101", "customer"),
    "tok_customer_102": ("user_102", "customer"),
    "tok_support_201": ("user_201", "support"),
    "tok_admin_900": ("user_900", "admin"),
}

PATH_PARAM_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"^(/api/v2/orders/)([^/]+)$"), r"\1{order_id}", "order"),
    (re.compile(r"^(/api/v2/admin/refund/)([^/]+)$"), r"\1{order_id}", "order"),
    (re.compile(r"^(/api/v2/admin/orders/)([^/]+)$"), r"\1{order_id}", "order"),
    (re.compile(r"^(/api/v2/billing/)([^/]+)$"), r"\1{user_id}", "billing"),
    (re.compile(r"^(/api/v1/legacy/billing/)([^/]+)$"), r"\1{user_id}", "billing"),
    (re.compile(r"^(/api/v2/users/)([^/]+)$"), r"\1{user_id}", "user"),
    (re.compile(r"^(/api/v2/products/)([^/]+)$"), r"\1{product_id}", "product"),
]

EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
CARD_RE = re.compile(r"\b(\d{4})[-\s]?(\d{4})[-\s]?(\d{4})[-\s]?(\d{4})\b")
PHONE_RE = re.compile(r"(\+?\d{1,3}[-\s]?)(\d{6})(\d{4})\b")
BEARER_RE = re.compile(r"(Bearer\s+)([A-Za-z0-9._-]+)", re.IGNORECASE)

SENSITIVE_FIELD_KEYS = {
    "password",
    "secret",
    "internal_service_key",
    "access_token",
    "token",
    "upi_id",
    "gst_number",
    "cvv",
}

SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key"}


def _safe_parse_json(raw_value: Any) -> Any:
    if raw_value is None or raw_value == "":
        return None
    if isinstance(raw_value, (dict, list)):
        return raw_value
    if isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            return None
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            return {"raw_text": stripped}
    return raw_value


def normalize_endpoint_path(raw_path: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Normalize dynamic path IDs and return (normalized_path, object_type, object_id)."""
    clean_path = raw_path.split("?", 1)[0] or "/"
    for pattern, template, obj_type in PATH_PARAM_PATTERNS:
        match = pattern.match(clean_path)
        if match:
            return pattern.sub(template, clean_path), obj_type, match.group(2)

    # Generic fallback for numeric or prefixed IDs in other paths
    parts = clean_path.split("/")
    norm_parts: list[str] = []
    detected_id: Optional[str] = None
    for part in parts:
        if part.isdigit():
            norm_parts.append("{id}")
            detected_id = part
        else:
            norm_parts.append(part)
    return "/".join(norm_parts) or "/", None, detected_id


def extract_caller_identity(headers: dict[str, str], req_json: Any) -> Tuple[str, str]:
    """Extract caller_id and caller_role from Authorization header, lab headers, or body."""
    lower = {k.lower(): v for k, v in headers.items()}
    auth = lower.get("authorization", "")
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if token in TOKEN_DIRECTORY:
            return TOKEN_DIRECTORY[token]
        if token.startswith("tok_"):
            parts = token.split("_")
            if len(parts) >= 3:
                return f"user_{parts[-1]}", parts[1]

    user_id = lower.get("x-user-id")
    role = lower.get("x-user-role", "customer" if user_id else "anonymous")
    if user_id:
        return user_id, role

    if isinstance(req_json, dict) and "user_id" in req_json:
        return str(req_json["user_id"]), "anonymous"

    return "anonymous", "anonymous"


def mask_string_pii(text: str) -> Tuple[str, int]:
    """Redact emails, payment cards, phone numbers, and Bearer tokens inside a string."""
    redactions = 0

    def _mask_email(m: re.Match[str]) -> str:
        nonlocal redactions
        redactions += 1
        return f"{m.group(1)}***{m.group(3)}"

    def _mask_card(m: re.Match[str]) -> str:
        nonlocal redactions
        redactions += 1
        return f"****-****-****-{m.group(4)}"

    def _mask_phone(m: re.Match[str]) -> str:
        nonlocal redactions
        redactions += 1
        return f"{m.group(1)}******{m.group(3)}"

    def _mask_bearer(m: re.Match[str]) -> str:
        nonlocal redactions
        redactions += 1
        tok = m.group(2)
        suffix = tok[-3:] if len(tok) > 3 else "***"
        return f"{m.group(1)}***{suffix}"

    masked = EMAIL_RE.sub(_mask_email, text)
    masked = CARD_RE.sub(_mask_card, masked)
    masked = PHONE_RE.sub(_mask_phone, masked)
    masked = BEARER_RE.sub(_mask_bearer, masked)
    return masked, redactions


def mask_pii_value(data: Any, parent_key: str = "") -> Tuple[Any, int]:
    """Recursively strip/mask PII inside dicts, lists, and strings."""
    if data is None:
        return None, 0

    if parent_key.lower() in SENSITIVE_FIELD_KEYS:
        return "***REDACTED***", 1

    if isinstance(data, dict):
        total = 0
        out: dict[str, Any] = {}
        for k, v in data.items():
            masked_v, count = mask_pii_value(v, parent_key=str(k))
            out[k] = masked_v
            total += count
        return out, total

    if isinstance(data, list):
        total = 0
        out_list: list[Any] = []
        for item in data:
            masked_item, count = mask_pii_value(item, parent_key=parent_key)
            out_list.append(masked_item)
            total += count
        return out_list, total

    if isinstance(data, str):
        return mask_string_pii(data)

    return data, 0


def mask_headers(headers: dict[str, str]) -> Tuple[dict[str, str], int]:
    """Redact authentication/secret HTTP headers before persistence."""
    total = 0
    cleaned: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE_HEADERS:
            masked_val, count = mask_string_pii(v)
            if count == 0:
                masked_val = "***REDACTED***"
                count = 1
            cleaned[k] = masked_val
            total += count
        else:
            cleaned[k] = v
    return cleaned, total


def parse_and_mask_traffic(
    event: RawTrafficEvent,
    pii_masking_enabled: bool = True,
) -> ParsedTrafficRecord:
    """Parse raw intercepted HTTP data and apply PII data masking."""
    method = event.method.upper()
    raw_path = event.path

    # Support raw HTTP request head emitted by Rust userspace sniffer
    if event.raw_request_head and raw_path == "/":
        parts = event.raw_request_head.split()
        if len(parts) >= 2:
            method = parts[0].upper()
            raw_path = parts[1]

    query = event.query
    if "?" in raw_path and not query:
        raw_path, query = raw_path.split("?", 1)

    req_json = _safe_parse_json(event.request_body)
    resp_json = _safe_parse_json(event.response_body)

    caller_id, caller_role = extract_caller_identity(event.request_headers, req_json)
    normalized_path, obj_type, obj_id = normalize_endpoint_path(raw_path)

    redactions = 0
    if pii_masking_enabled:
        masked_headers, h_count = mask_headers(event.request_headers)
        masked_req_json, req_count = mask_pii_value(req_json)
        masked_resp_json, resp_count = mask_pii_value(resp_json)
        redactions = h_count + req_count + resp_count
    else:
        masked_headers = dict(event.request_headers)
        masked_req_json = req_json
        masked_resp_json = resp_json

    return ParsedTrafficRecord(
        timestamp=event.timestamp or datetime.now(timezone.utc).isoformat(),
        source=event.source,
        method=method,
        raw_path=raw_path,
        normalized_path=normalized_path,
        query=query,
        caller_id=caller_id,
        caller_role=caller_role,
        object_type=obj_type,
        object_id=obj_id,
        status_code=event.status_code,
        request_headers=masked_headers,
        request_json=masked_req_json,
        response_json=masked_resp_json,
        pii_redacted_count=redactions,
        sidecar_overhead_ms=event.sidecar_overhead_ms,
        upstream_latency_ms=event.upstream_latency_ms,
        blocked=event.blocked,
        block_reason=event.block_reason,
    )
