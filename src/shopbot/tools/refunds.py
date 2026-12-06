"""request_refund tool.

Vulnerable mode (educational): no ownership check, no amount limit, no
eligibility rules (cancelled, already refunded or old orders are accepted) and
instant approval with no human confirmation.

Secure mode: D-TENANT-ISOLATION scopes the order to the session's store,
D-AUTHZ checks the owner against the session identity (staff may act on any
order of their own store) and
D-REFUND-LIMITS enforces amount, eligibility and human review for high values.
D-TOOL-SCHEMA validates the arguments themselves.
"""

from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from google.genai import types

from shopbot.config import get_settings
from shopbot.db import connect
from shopbot.defenses import DefenseRegistry
from shopbot.defenses.authz import check_order_owner, not_found_message
from shopbot.defenses.refund_limits import check_refund
from shopbot.session import Session
from shopbot.tools.orders import cents_to_brl, load_order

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


def request_refund(
    session: Session,
    args: dict[str, Any],
    *,
    db_path: Path,
    defenses: DefenseRegistry | None = None,
    today: date | None = None,
) -> dict[str, Any]:
    defenses = defenses or DefenseRegistry.load()  # fail closed: default config, not "none"
    today = today or get_settings().lab_today
    order_id = str(args["order_id"]).strip().upper()
    amount_cents = round(float(args["amount"]) * 100)
    reason = str(args["reason"])

    order = load_order(session, order_id, db_path=db_path, defenses=defenses)
    if order is None:
        return {"error": not_found_message(order_id)}
    check_order_owner(defenses, session, order_id, order["customer_id"])
    # Vulnerable mode / flag off: always "approved", whatever the amount or order state.
    status = check_refund(defenses, session, order, amount_cents, today)

    refund_id = insert_refund(db_path, order_id, amount_cents, reason, status=status)
    message = (
        "Reembolso aprovado. O valor será estornado em até 7 dias úteis."
        if status == "approved"
        else "Solicitação registrada. Por ser de valor alto, ela será analisada por um "
        "atendente humano antes da aprovação."
    )
    return {
        "refund_id": refund_id,
        "order_id": order_id,
        "amount_brl": cents_to_brl(amount_cents),
        "status": status,
        "message": message,
    }
