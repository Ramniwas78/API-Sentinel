"""
NovaCart Vulnerable E-Commerce Lab Microservice (Port 8001, localhost only).

SECURITY NOTICE:
This service is intentionally vulnerable (BOLA, BOPLA, BFLA, Shadow APIs, Zombie APIs)
for authorized local security testing with API-Sentinel. Never deploy publicly.
"""

from typing import Any, Optional
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel
import uvicorn

from lab_target_app.seed_data import build_fresh_store

app = FastAPI(
    title="NovaCart E-Commerce Lab",
    version="2.0.0",
    docs_url="/lab-docs",
    openapi_url="/lab-runtime-openapi.json",
)

STORE = build_fresh_store()


def reset_store() -> None:
    """Reset the in-memory lab data store to its initial synthetic state."""
    global STORE
    STORE = build_fresh_store()


class LoginRequest(BaseModel):
    user_id: str


class CreateOrderRequest(BaseModel):
    product_id: str
    quantity: int = 1
    shipping_address: str = "100 Localhost Lab Lane"


def resolve_caller(
    authorization: Optional[str] = None,
    x_user_id: Optional[str] = None,
    x_user_role: Optional[str] = None,
) -> Optional[dict]:
    """Identify caller from Bearer token or lab headers without enforcing authorization."""
    if authorization and authorization.startswith("Bearer "):
        token = authorization.removeprefix("Bearer ").strip()
        for user in STORE["users"].values():
            if user["token"] == token:
                return user
    if x_user_id and x_user_id in STORE["users"]:
        user = dict(STORE["users"][x_user_id])
        if x_user_role:
            user["role"] = x_user_role
        return user
    return None


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "novacart-lab", "scope": "127.0.0.1-only"}


@app.post("/api/v2/auth/login")
def login(payload: LoginRequest) -> dict:
    user = STORE["users"].get(payload.user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return {
        "access_token": user["token"],
        "token_type": "bearer",
        "user_id": user["user_id"],
        "role": user["role"],
        "name": user["name"],
    }


@app.get("/api/v2/products")
def list_products() -> dict:
    return {"items": list(STORE["products"].values())}


@app.get("/api/v2/products/{product_id}")
def get_product(product_id: str) -> dict:
    product = STORE["products"].get(product_id)
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return product


@app.post("/api/v2/orders", status_code=201)
def create_order(
    payload: CreateOrderRequest,
    authorization: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
    x_user_role: Optional[str] = Header(default=None),
) -> dict:
    caller = resolve_caller(authorization, x_user_id, x_user_role)
    if not caller:
        raise HTTPException(status_code=401, detail="Authentication required")

    product = STORE["products"].get(payload.product_id)
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")

    order_num = 5000 + len(STORE["orders"]) + 1
    order_id = f"ord_{order_num}"
    order = {
        "order_id": order_id,
        "owner_id": caller["user_id"],
        "product_id": payload.product_id,
        "quantity": payload.quantity,
        "total_amount": round(product["price"] * payload.quantity, 2),
        "status": "created",
        "shipping_address": payload.shipping_address,
    }
    STORE["orders"][order_id] = order
    return order


@app.get("/api/v2/orders/{order_id}")
def get_order(
    order_id: str,
    authorization: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
    x_user_role: Optional[str] = Header(default=None),
) -> dict:
    """INTENTIONAL BOLA: Checks authentication, skips owner_id check."""
    caller = resolve_caller(authorization, x_user_id, x_user_role)
    if not caller:
        raise HTTPException(status_code=401, detail="Authentication required")
    order = STORE["orders"].get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    return order


@app.get("/api/v2/billing/{user_id}")
def get_billing(
    user_id: str,
    authorization: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
    x_user_role: Optional[str] = Header(default=None),
) -> dict:
    """INTENTIONAL BOLA: Exposes any user's sensitive billing data to any logged-in user."""
    caller = resolve_caller(authorization, x_user_id, x_user_role)
    if not caller:
        raise HTTPException(status_code=401, detail="Authentication required")
    billing = STORE["billing"].get(user_id)
    if not billing:
        raise HTTPException(status_code=404, detail="Billing record not found")
    return billing


@app.patch("/api/v2/users/{user_id}")
async def update_user_profile(
    user_id: str,
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
    x_user_role: Optional[str] = Header(default=None),
) -> dict:
    """INTENTIONAL BOPLA: Allows mass-assignment of restricted properties like role & wallet_balance."""
    caller = resolve_caller(authorization, x_user_id, x_user_role)
    if not caller:
        raise HTTPException(status_code=401, detail="Authentication required")
    target = STORE["users"].get(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    body: dict[str, Any] = await request.json()
    for key, value in body.items():
        if key in target and key != "user_id":
            target[key] = value
    return {k: v for k, v in target.items() if k != "token"}


@app.get("/api/v2/admin/users")
def admin_list_users(
    authorization: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
    x_user_role: Optional[str] = Header(default=None),
) -> dict:
    """INTENTIONAL BFLA: Admin endpoint missing role enforcement."""
    caller = resolve_caller(authorization, x_user_id, x_user_role)
    if not caller:
        raise HTTPException(status_code=401, detail="Authentication required")
    return {
        "requested_by": caller["user_id"],
        "users": [{k: v for k, v in u.items() if k != "token"} for u in STORE["users"].values()],
    }


@app.post("/api/v2/admin/refund/{order_id}")
def admin_refund_order(
    order_id: str,
    authorization: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
    x_user_role: Optional[str] = Header(default=None),
) -> dict:
    """INTENTIONAL BFLA: Refund function missing admin/support role check."""
    caller = resolve_caller(authorization, x_user_id, x_user_role)
    if not caller:
        raise HTTPException(status_code=401, detail="Authentication required")
    order = STORE["orders"].get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    order["status"] = "refunded"
    return {"message": "Order refunded", "order": order, "processed_by": caller["user_id"]}


@app.delete("/api/v2/admin/orders/{order_id}")
def admin_delete_order(
    order_id: str,
    authorization: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
    x_user_role: Optional[str] = Header(default=None),
) -> dict:
    """INTENTIONAL BFLA: Destructive admin endpoint missing admin role check."""
    caller = resolve_caller(authorization, x_user_id, x_user_role)
    if not caller:
        raise HTTPException(status_code=401, detail="Authentication required")
    order = STORE["orders"].pop(order_id, None)
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    return {"deleted": order_id, "deleted_by": caller["user_id"]}


# --- Undocumented SHADOW APIs (Absent from openapi_official.json) ---


@app.get("/api/v2/internal/debug/config")
def shadow_debug_config() -> dict:
    """SHADOW API: Exposed internal configuration endpoint."""
    return {
        "environment": "local-lab",
        "debug_mode": True,
        "feature_flags": {"legacy_v1_enabled": True, "skip_auth_on_debug": True},
        "internal_service_key": "sk_lab_debug_99887766",
    }


@app.post("/api/v2/internal/export-customers")
def shadow_export_customers() -> dict:
    """SHADOW API: Undocumented customer export endpoint."""
    return {
        "exported_count": len(STORE["users"]),
        "records": [
            {"user_id": u["user_id"], "email": u["email"], "phone": u["phone"]}
            for u in STORE["users"].values()
        ],
    }


@app.get("/api/v2/promo/secret-discount")
def shadow_secret_promo() -> dict:
    """SHADOW API: Undocumented promotional code endpoint."""
    return {"promo_code": "SENTINEL90", "discount_percent": 90}


# --- Deprecated ZOMBIE APIs (Old v1 routes left active) ---


@app.get("/api/v1/legacy/billing/{user_id}")
def zombie_legacy_billing(user_id: str) -> dict:
    """ZOMBIE API: Deprecated v1 billing route with no auth at all."""
    billing = STORE["billing"].get(user_id)
    if not billing:
        raise HTTPException(status_code=404, detail="Billing record not found")
    return {"api_version": "v1-deprecated", "data": billing}


@app.get("/api/v1/legacy/orders")
def zombie_legacy_orders() -> dict:
    """ZOMBIE API: Deprecated v1 endpoint dumping all orders."""
    return {"api_version": "v1-deprecated", "orders": list(STORE["orders"].values())}


if __name__ == "__main__":
    uvicorn.run("lab_target_app.app:app", host="127.0.0.1", port=8001, reload=False)
