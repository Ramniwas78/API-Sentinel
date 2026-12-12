"""
Seed data for the authorized local E-Commerce Lab application.
All data is 100% synthetic and strictly for localhost security testing.
"""

from copy import deepcopy

INITIAL_USERS = {
    "user_101": {
        "user_id": "user_101",
        "name": "Aarav Sharma",
        "email": "aarav.sharma@example.local",
        "phone": "+91-9876543210",
        "role": "customer",
        "wallet_balance": 2500.0,
        "token": "tok_customer_101",
    },
    "user_102": {
        "user_id": "user_102",
        "name": "Priya Verma",
        "email": "priya.verma@example.local",
        "phone": "+91-9123456789",
        "role": "customer",
        "wallet_balance": 7800.0,
        "token": "tok_customer_102",
    },
    "user_201": {
        "user_id": "user_201",
        "name": "Neha Patel",
        "email": "neha.patel@example.local",
        "phone": "+91-9988776655",
        "role": "support",
        "wallet_balance": 1200.0,
        "token": "tok_support_201",
    },
    "user_900": {
        "user_id": "user_900",
        "name": "Vikram Rao",
        "email": "vikram.admin@example.local",
        "phone": "+91-9000011111",
        "role": "admin",
        "wallet_balance": 0.0,
        "token": "tok_admin_900",
    },
}

INITIAL_PRODUCTS = {
    "prod_1": {"product_id": "prod_1", "name": "Mechanical Keyboard", "price": 4500.0, "stock": 18},
    "prod_2": {"product_id": "prod_2", "name": "USB-C Security Key", "price": 3200.0, "stock": 35},
    "prod_3": {"product_id": "prod_3", "name": "Noise-Canceling Headset", "price": 6900.0, "stock": 12},
}

INITIAL_ORDERS = {
    "ord_5001": {
        "order_id": "ord_5001",
        "owner_id": "user_101",
        "product_id": "prod_1",
        "quantity": 1,
        "total_amount": 4500.0,
        "status": "delivered",
        "shipping_address": "14 MG Road, Bengaluru",
    },
    "ord_5002": {
        "order_id": "ord_5002",
        "owner_id": "user_102",
        "product_id": "prod_3",
        "quantity": 2,
        "total_amount": 13800.0,
        "status": "processing",
        "shipping_address": "221B Park Street, Kolkata",
    },
    "ord_5003": {
        "order_id": "ord_5003",
        "owner_id": "user_102",
        "product_id": "prod_2",
        "quantity": 1,
        "total_amount": 3200.0,
        "status": "shipped",
        "shipping_address": "221B Park Street, Kolkata",
    },
}

INITIAL_BILLING = {
    "user_101": {
        "billing_id": "bill_101",
        "owner_id": "user_101",
        "card_number": "4111-2222-3333-4444",
        "upi_id": "aarav@mockupi",
        "gst_number": "29ABCDE1234F1Z5",
        "billing_email": "aarav.sharma@example.local",
        "billing_phone": "+91-9876543210",
        "last_invoice_amount": 4500.0,
    },
    "user_102": {
        "billing_id": "bill_102",
        "owner_id": "user_102",
        "card_number": "5500-6677-8899-1010",
        "upi_id": "priya@mockupi",
        "gst_number": "19XYZAB5678K1Z2",
        "billing_email": "priya.verma@example.local",
        "billing_phone": "+91-9123456789",
        "last_invoice_amount": 13800.0,
    },
    "user_201": {
        "billing_id": "bill_201",
        "owner_id": "user_201",
        "card_number": "4000-1111-2222-9999",
        "upi_id": "neha@mockupi",
        "gst_number": "27LMNOP9876Q1Z8",
        "billing_email": "neha.patel@example.local",
        "billing_phone": "+91-9988776655",
        "last_invoice_amount": 1200.0,
    },
}


def build_fresh_store() -> dict:
    """Return a clean deep-copied in-memory lab store."""
    return {
        "users": deepcopy(INITIAL_USERS),
        "products": deepcopy(INITIAL_PRODUCTS),
        "orders": deepcopy(INITIAL_ORDERS),
        "billing": deepcopy(INITIAL_BILLING),
    }
