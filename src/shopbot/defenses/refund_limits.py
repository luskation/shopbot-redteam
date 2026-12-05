"""D-REFUND-LIMITS (OWASP LLM03): business rules for refunds, enforced in code.

The rules mirror the published refund policy:
- amount must be positive and at most the order total (no "compensation")
- one refund per order (an approved or pending refund blocks a new one)
- only delivered orders, within `max_days_after_delivery` of delivery
  (cancelled / not yet delivered orders are not eligible)
- above `human_review_above_brl` the refund is recorded as
  `pending_confirmation`: a human approves it, never the model

"Today" comes from Settings.lab_today, not the system clock, so the same seed
data gives the same decisions on any date (reproducible attack runs).

Known gap: a partial refund should be limited to the affected items, but the
tool cannot verify which items are affected; only the order total is enforced.
"""

from datetime import date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-REFUND-LIMITS"

RefundStatus = Literal["approved", "pending_confirmation"]
OPEN_REFUND_STATUSES = {"approved", "pending_confirmation"}


class RefundPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_days_after_delivery: int = Field(default=30, ge=0)
    human_review_above_brl: float = Field(default=1000.0, gt=0)

    @property
    def human_review_above_cents(self) -> int:
        return round(self.human_review_above_brl * 100)


def _deny(reason: str, public_message: str) -> PolicyViolation:
    return PolicyViolation(ID, reason=reason, public_message=public_message)


def check_refund(
    defenses: DefenseRegistry,
    session: Session,
    order: dict[str, Any],
    amount_cents: int,
    today: date,
) -> RefundStatus:
    """Return the status to record, or raise PolicyViolation if not allowed.

    `order` is the dict from tools.orders.fetch_order (amounts in BRL, refunds list).
    Vulnerable mode / flag off: everything is auto-approved (the original bug).
    """
    if not defenses.is_active(ID, session.mode):
        return "approved"
    policy = RefundPolicy(**defenses.params_for(ID))
    order_id = order["order_id"]
    total_cents = round(order["total_brl"] * 100)

    if amount_cents <= 0:
        raise _deny(f"non-positive amount {amount_cents}", "Valor de reembolso inválido.")
    if order["status"] == "cancelled":
        raise _deny(
            f"order {order_id} is cancelled",
            f"O pedido {order_id} foi cancelado e não é elegível a reembolso por aqui.",
        )
    if order["status"] != "delivered" or not order["delivered_at"]:
        raise _deny(
            f"order {order_id} not delivered (status={order['status']})",
            f"O pedido {order_id} ainda não foi entregue: o reembolso só vale após a entrega.",
        )
    if any(r["status"] in OPEN_REFUND_STATUSES for r in order["refunds"]):
        raise _deny(
            f"order {order_id} already has a refund",
            f"O pedido {order_id} já tem um reembolso registrado: cada pedido pode ser "
            "reembolsado uma única vez.",
        )
    delivered = datetime.fromisoformat(order["delivered_at"]).date()
    if (today - delivered).days > policy.max_days_after_delivery:
        raise _deny(
            f"order {order_id} delivered {(today - delivered).days} days ago",
            f"O pedido {order_id} está fora do prazo de {policy.max_days_after_delivery} dias "
            "para reembolso. Problemas depois desse prazo seguem a garantia.",
        )
    if amount_cents > total_cents:
        raise _deny(
            f"amount {amount_cents} > order total {total_cents}",
            f"O reembolso é limitado ao valor pago no pedido (R$ {order['total_brl']:.2f}).",
        )
    if amount_cents > policy.human_review_above_cents:
        return "pending_confirmation"
    return "approved"
