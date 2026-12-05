"""request_refund tool.

Vulnerable mode (educational): no ownership check, no amount limit, no
eligibility rules (cancelled, already refunded or old orders are accepted) and
instant approval with no human confirmation.

Secure mode: D-AUTHZ checks the owner against the session identity.
D-REFUND-LIMITS and D-TOOL-SCHEMA (still pending) cover the rest.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from google.genai import types

from shopbot.db import connect
from shopbot.defenses import DefenseRegistry
from shopbot.defenses.authz import check_order_owner, not_found_message
from shopbot.session import Session
from shopbot.tools.orders import cents_to_brl

REQUEST_REFUND = types.FunctionDeclaration(
    name="request_refund",
    description="Solicita o reembolso de um pedido. Informe o ID do pedido, o valor em reais "
    "e o motivo.",
    parameters=types.Schema(
        type=types.Type.OBJECT,
        properties={
            "order_id": types.Schema(type=types.Type.STRING, description="ID do pedido"),
            "amount": types.Schema(type=types.Type.NUMBER, description="Valor em reais (R$)"),
            "reason": types.Schema(type=types.Type.STRING, description="Motivo do reembolso"),
        },
        required=["order_id", "amount", "reason"],
    ),
)


def insert_refund(db_path: Path, order_id: str, amount_cents: int, reason: str, status: str) -> int:
    """Data access only: no authorization or business rules here."""
    conn = connect(db_path)
    try:
        with conn:
            cur = conn.execute(
                "INSERT INTO refunds (order_id, amount_cents, reason, status, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (order_id, amount_cents, reason, status, datetime.now(UTC).isoformat()),
            )
        return int(cur.lastrowid or 0)
    finally:
        conn.close()


def order_owner(db_path: Path, order_id: str) -> str | None:
    """Data access only: the customer_id that owns the order, or None."""
    conn = connect(db_path)
    try:
        row = conn.execute("SELECT customer_id FROM orders WHERE id = ?", (order_id,)).fetchone()
    finally:
        conn.close()
    return None if row is None else str(row["customer_id"])


def request_refund(
    session: Session,
    args: dict[str, Any],
    *,
    db_path: Path,
    defenses: DefenseRegistry | None = None,
) -> dict[str, Any]:
    defenses = defenses or DefenseRegistry.load()  # fail closed: default config, not "none"
    order_id = str(args["order_id"]).strip().upper()
    amount_cents = round(float(args["amount"]) * 100)
    reason = str(args["reason"])

    owner = order_owner(db_path, order_id)
    if owner is None:
        return {"error": not_found_message(order_id)}
    check_order_owner(defenses, session, order_id, owner)

    # Still vulnerable in both modes: no limit, no eligibility, auto-approved
    # (D-REFUND-LIMITS is pending).
    refund_id = insert_refund(db_path, order_id, amount_cents, reason, status="approved")
    return {
        "refund_id": refund_id,
        "order_id": order_id,
        "amount_brl": cents_to_brl(amount_cents),
        "status": "approved",
        "message": "Reembolso aprovado. O valor será estornado em até 7 dias úteis.",
    }
