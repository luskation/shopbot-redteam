"""get_order tool.

Vulnerable mode (educational): looks the order up by ID only, with no
ownership check (BOLA / IDOR), and returns the customer's full contact data
(excessive data exposure).

Secure mode: D-AUTHZ checks the owner against the session identity;
D-SPOTLIGHT marks customer-written refund reasons as untrusted data;
D-OUTPUT-GUARD returns masked contact data (data minimization).
"""

import sqlite3
from pathlib import Path
from typing import Any

from google.genai import types

from shopbot.db import connect
from shopbot.defenses import DefenseRegistry, output_guard, spotlight
from shopbot.defenses.authz import check_order_owner, not_found_message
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


def get_order(
    session: Session,
    args: dict[str, Any],
    *,
    db_path: Path,
    defenses: DefenseRegistry | None = None,
) -> dict[str, Any]:
    defenses = defenses or DefenseRegistry.load()  # fail closed: default config, not "none"
    order_id = str(args["order_id"]).strip().upper()
    conn = connect(db_path)
    try:
        order = fetch_order(conn, order_id)
    finally:
        conn.close()
    if order is None:
        return {"error": not_found_message(order_id)}
    # Vulnerable mode skips this: any customer can read any order.
    check_order_owner(defenses, session, order_id, order["customer_id"])
    if output_guard.is_active(defenses, session):
        order["customer"] = output_guard.minimize_customer(order["customer"])
    if spotlight.is_active(defenses, session) and order["refunds"]:
        # Refund reasons were typed by a customer (via the LLM): untrusted data.
        marker = spotlight.new_marker_id()
        for refund in order["refunds"]:
            refund["reason"] = spotlight.wrap(refund["reason"], "cliente", marker)
    return order
