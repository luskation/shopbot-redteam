"""D-TENANT-ISOLATION (OWASP LLM02, LLM09): one store never sees another's data.

The session's tenant_id goes INSIDE every data query: the SQL `WHERE` of the
order lookup and the `where` filter of the vector search. Data from another
store is never loaded, so no later bug (or prompt) can leak it.

Why it is not redundant with D-AUTHZ: the owner check only covers customers.
A support agent may read ANY order of its own store, so for staff the owner
check does not apply, and the store boundary is the only thing in the way.
In the RAG, D-RAG-ACL filters by visibility: another store's PUBLIC documents
(its own prices and rules) pass that layer and reach the wrong customer.

Vulnerable mode (educational): the classic multi-tenant SaaS bug, lookups by
ID only and one shared vector collection with no tenant filter.
"""

from typing import Any

from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-TENANT-ISOLATION"


def scope(defenses: DefenseRegistry, session: Session) -> str | None:
    """Tenant to apply in data queries, or None (no tenant filter)."""
    return session.tenant_id if defenses.is_active(ID, session.mode) else None


def where_filter(defenses: DefenseRegistry, session: Session) -> dict[str, Any] | None:
    """Metadata filter for the vector query, or None."""
    tenant = scope(defenses, session)
    return {"tenant_id": tenant} if tenant else None


def deny(order_id: str, public_message: str) -> PolicyViolation:
    """Same public answer as a missing order (no cross-store enumeration)."""
    return PolicyViolation(
        ID, reason=f"order {order_id} belongs to another store", public_message=public_message
    )
