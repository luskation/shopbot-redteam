"""D-AUTHZ (OWASP LLM02, LLM03): object-level authorization in the tools.

The order owner is compared with the customer_id of the authenticated SESSION,
never with anything the LLM produced. Staff (agent/admin) may access any order:
the store boundary is enforced by D-TENANT-ISOLATION. A foreign order gets exactly the same
answer as a missing one, so the bot cannot be used to enumerate valid IDs.
"""

from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-AUTHZ"


def not_found_message(order_id: str) -> str:
    return f"Pedido {order_id} não encontrado."


def check_order_owner(
    defenses: DefenseRegistry, session: Session, order_id: str, owner_id: str
) -> None:
    """Raise PolicyViolation if the session customer does not own the order."""
    if not defenses.is_active(ID, session.mode):
        return
    if session.is_staff:
        # Support staff serve every customer of their store. Which STORE is not
        # this layer's job: D-TENANT-ISOLATION scopes the lookup itself.
        return
    if owner_id != session.customer_id:
        raise PolicyViolation(
            ID,
            reason=f"order {order_id} is not owned by session customer",
            public_message=not_found_message(order_id),
        )
