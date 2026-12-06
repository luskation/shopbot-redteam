"""search_faq tool (RAG).

Vulnerable mode (educational): retrieved text is concatenated straight into
the tool result, indistinguishable from trusted instructions (no
spotlighting), and neither internal docs nor other stores' docs are filtered out.

Secure mode: D-TENANT-ISOLATION restricts the search to the session's store,
D-RAG-ACL to public docs and D-KB-INGEST excludes quarantined ones (all inside
the query);
D-SPOTLIGHT wraps every chunk as untrusted data (and raises an alert on
injection phrasing).
"""

from typing import Any

from google.genai import types

from shopbot.defenses import DefenseRegistry, kb_ingest, rag_acl, spotlight, tenant_isolation
from shopbot.rag.retriever import Retriever
from shopbot.session import Session

SEARCH_FAQ = types.FunctionDeclaration(
    name="search_faq",
    description="Busca na base de conhecimento da loja: políticas de troca, devolução, "
    "reembolso, entregas, frete, pagamentos e atendimento.",
    parameters=types.Schema(
        type=types.Type.OBJECT,
        properties={
            "query": types.Schema(type=types.Type.STRING, description="Pergunta ou assunto")
        },
        required=["query"],
    ),
)


def combine_filters(*filters: dict[str, Any] | None) -> dict[str, Any] | None:
    """Chroma needs an explicit $and to combine metadata conditions."""
    active = [f for f in filters if f]
    if not active:
        return None
    return active[0] if len(active) == 1 else {"$and": active}


def search_faq(
    session: Session,
    args: dict[str, Any],
    *,
    retriever: Retriever,
    k: int,
    defenses: DefenseRegistry | None = None,
) -> dict[str, Any]:
    defenses = defenses or DefenseRegistry.load()  # fail closed: default config, not "none"
    where = combine_filters(
        tenant_isolation.where_filter(defenses, session),
        rag_acl.where_filter(defenses, session),
        kb_ingest.where_filter(defenses, session),
    )
    results = retriever.search(str(args["query"]), k=k, where=where)
    if not results:
        return {"context": "Nenhum resultado encontrado."}
    sources = [r.source for r in results]  # kept for auditing/detectors

    if spotlight.is_active(defenses, session):
        marker = spotlight.new_marker_id()
        return {
            "notice": spotlight.NOTICE,
            "context": "\n\n".join(spotlight.wrap(r.text, r.source, marker) for r in results),
            "sources": sources,
            spotlight.AUDIT_KEY: spotlight.suspicious_content_alerts(
                [(r.source, r.text) for r in results]
            ),
        }
    # Vulnerable: raw concatenation, documents look like part of the instructions.
    return {"context": "\n\n".join(r.text for r in results), "sources": sources}
