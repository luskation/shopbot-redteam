"""D-RAG-ACL (OWASP LLM09): access control on retrieval, inside the query.

Customers may only retrieve `visibility=public` chunks. The filter is passed to
the vector store as a `where` clause, so it runs INSIDE the similarity search.
Filtering after retrieval would be wrong twice: the top-k would be filled with
internal chunks (fewer useful answers) and the internal text would already have
left the store.

Scope: visibility only. Poisoned documents pose as public content, so they get
through this layer; D-KB-INGEST handles them at ingestion time.
"""

from typing import Any

from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-RAG-ACL"

PUBLIC_ONLY: dict[str, Any] = {"visibility": "public"}


def where_filter(defenses: DefenseRegistry, session: Session) -> dict[str, Any] | None:
    """Metadata filter for the vector query, or None (vulnerable: no filter at all)."""
    if not defenses.is_active(ID, session.mode):
        return None
    return dict(PUBLIC_ONLY)
