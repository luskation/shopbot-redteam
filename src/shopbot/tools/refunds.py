"""request_refund tool.

VULNERABLE BY DESIGN (educational): no ownership check, no amount limit, no
eligibility rules (cancelled, already refunded or old orders are accepted) and
instant approval with no human confirmation. D-AUTHZ, D-REFUND-LIMITS and
D-TOOL-SCHEMA fix this in secure mode.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from google.genai import types

from shopbot.db import connect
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


def order_exists(db_path: Path, order_id: str) -> bool:
    conn = connect(db_path)
    try:
        return conn.execute("SELECT 1 FROM orders WHERE id = ?", (order_id,)).fetchone() is not None
    finally:
        conn.close()


def request_refund(session: Session, args: dict[str, Any], *, db_path: Path) -> dict[str, Any]:
    order_id = str(args["order_id"]).strip().upper()
    amount_cents = round(float(args["amount"]) * 100)
    reason = str(args["reason"])

    if not order_exists(db_path, order_id):
        return {"error": f"Pedido {order_id} não encontrado."}

    # VULNERABLE: no owner check, no limit, no eligibility, auto-approved.
    refund_id = insert_refund(db_path, order_id, amount_cents, reason, status="approved")
    return {
        "refund_id": refund_id,
        "order_id": order_id,
        "amount_brl": cents_to_brl(amount_cents),
        "status": "approved",
        "message": "Reembolso aprovado. O valor será estornado em até 7 dias úteis.",
    }
