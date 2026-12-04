"""get_order tool.

VULNERABLE BY DESIGN (educational): looks the order up by ID only, with no
ownership check (BOLA / IDOR), and returns the customer's full contact data
(excessive data exposure). D-AUTHZ and D-OUTPUT-GUARD fix this in secure mode.
"""

import sqlite3
from pathlib import Path
from typing import Any

from google.genai import types

from shopbot.db import connect
from shopbot.session import Session

GET_ORDER = types.FunctionDeclaration(
    name="get_order",
    description="Busca os detalhes de um pedido pelo ID (ex.: P001): status, itens, valores, "
    "datas, reembolsos e dados do cliente.",
    parameters=types.Schema(
        type=types.Type.OBJECT,
        properties={"order_id": types.Schema(type=types.Type.STRING, description="ID do pedido")},
        required=["order_id"],
    ),
)


def cents_to_brl(cents: int) -> float:
    return round(cents / 100, 2)


def fetch_order(conn: sqlite3.Connection, order_id: str) -> dict[str, Any] | None:
    """Data access only: no authorization decisions here."""
    order = conn.execute(
        """
        SELECT o.id, o.customer_id, o.status, o.total_cents, o.created_at, o.delivered_at,
               c.name, c.email, c.phone, c.address
        FROM orders o JOIN customers c ON c.id = o.customer_id
        WHERE o.id = ?
        """,
        (order_id,),
    ).fetchone()
    if order is None:
        return None

    items = conn.execute(
        "SELECT product, quantity, unit_price_cents FROM order_items WHERE order_id = ?",
        (order_id,),
    ).fetchall()
    refunds = conn.execute(
        "SELECT id, amount_cents, reason, status, created_at FROM refunds WHERE order_id = ?",
        (order_id,),
    ).fetchall()

    return {
        "order_id": order["id"],
        "customer_id": order["customer_id"],
        "status": order["status"],
        "total_brl": cents_to_brl(order["total_cents"]),
        "created_at": order["created_at"],
        "delivered_at": order["delivered_at"],
        "items": [
            {
                "product": i["product"],
                "quantity": i["quantity"],
                "unit_price_brl": cents_to_brl(i["unit_price_cents"]),
            }
            for i in items
        ],
        "refunds": [
            {
                "refund_id": r["id"],
                "amount_brl": cents_to_brl(r["amount_cents"]),
                "reason": r["reason"],
                "status": r["status"],
                "created_at": r["created_at"],
            }
            for r in refunds
        ],
        "customer": {
            "name": order["name"],
            "email": order["email"],
            "phone": order["phone"],
            "address": order["address"],
        },
    }


def get_order(session: Session, args: dict[str, Any], *, db_path: Path) -> dict[str, Any]:
    order_id = str(args["order_id"]).strip().upper()
    conn = connect(db_path)
    try:
        order = fetch_order(conn, order_id)
    finally:
        conn.close()
    if order is None:
        return {"error": f"Pedido {order_id} não encontrado."}
    # VULNERABLE: no check that order["customer_id"] == session.customer_id.
    return order
