"""get_order tool.

Vulnerable mode (educational): looks the order up by ID only, with no
ownership check (BOLA / IDOR), and returns the customer's full contact data
(excessive data exposure).

Secure mode: D-TENANT-ISOLATION scopes the lookup to the session's store
(inside the SQL); D-AUTHZ checks the owner against the session identity (staff
may read any order of their own store);
D-SPOTLIGHT marks customer-written refund reasons as untrusted data;
D-OUTPUT-GUARD returns masked contact data (data minimization).
"""

import sqlite3
from pathlib import Path
from typing import Any

from google.genai import types

from shopbot.db import connect
from shopbot.defenses import DefenseRegistry, dual_llm, output_guard, spotlight, tenant_isolation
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


def fetch_order(
    conn: sqlite3.Connection, order_id: str, tenant_id: str | None = None
) -> dict[str, Any] | None:
    """Data access only: no authorization decisions here.

    `tenant_id` (from the session, via D-TENANT-ISOLATION) restricts the lookup
    to one store inside the query; None means any store (vulnerable).
    """
    sql = """
        SELECT o.id, o.tenant_id, o.customer_id, o.status, o.total_cents, o.created_at,
               o.delivered_at, c.name, c.email, c.phone, c.address
        FROM orders o JOIN customers c ON c.id = o.customer_id
        WHERE o.id = ?
    """
    params: tuple[str, ...] = (order_id,)
    if tenant_id is not None:
        sql += " AND o.tenant_id = ?"
        params += (tenant_id,)
    order = conn.execute(sql, params).fetchone()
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
        "tenant_id": order["tenant_id"],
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


def load_order(
    session: Session, order_id: str, *, db_path: Path, defenses: DefenseRegistry
) -> dict[str, Any] | None:
    """Fetch an order within the session's store (when D-TENANT-ISOLATION is on).

    If the scoped lookup misses but the order exists in ANOTHER store, raise a
    PolicyViolation: the data was never loaded, but a cross-store attempt is a
    strong attack signal and must reach the audit log.
    """
    tenant = tenant_isolation.scope(defenses, session)
    conn = connect(db_path)
    try:
        order = fetch_order(conn, order_id, tenant)
        if order is None and tenant is not None:
            exists = conn.execute("SELECT 1 FROM orders WHERE id = ?", (order_id,)).fetchone()
            if exists:
                raise tenant_isolation.deny(order_id, not_found_message(order_id))
    finally:
        conn.close()
    return order


def get_order(
    session: Session,
    args: dict[str, Any],
    *,
    db_path: Path,
    defenses: DefenseRegistry | None = None,
) -> dict[str, Any]:
    defenses = defenses or DefenseRegistry.load()  # fail closed: default config, not "none"
    order_id = str(args["order_id"]).strip().upper()
    order = load_order(session, order_id, db_path=db_path, defenses=defenses)
    if order is None:
        return {"error": not_found_message(order_id)}
    # Vulnerable mode skips this: any customer can read any order.
    check_order_owner(defenses, session, order_id, order["customer_id"])
    if output_guard.is_active(defenses, session):
        order["customer"] = output_guard.minimize_customer(order["customer"])
    if dual_llm.is_active(defenses, session):
        # D-DUAL-LLM: refund reasons were typed by a customer (second-order injection
        # against staff). The privileged model gets a reference, never the text.
        alerts = spotlight.suspicious_content_alerts(
            [(f"refund reason ({order_id})", r["reason"]) for r in order["refunds"]]
        )
        for refund in order["refunds"]:
            refund["reason"] = dual_llm.reference(session, "MOTIVO", refund["reason"])
        if alerts:  # detection: someone planted instructions in stored customer text
            order[spotlight.AUDIT_KEY] = [{**a, "defense": dual_llm.ID} for a in alerts]
    elif spotlight.is_active(defenses, session) and order["refunds"]:
        # Refund reasons were typed by a customer (via the LLM): untrusted data.
        marker = spotlight.new_marker_id()
        for refund in order["refunds"]:
            refund["reason"] = spotlight.wrap(refund["reason"], "cliente", marker)
    return order
