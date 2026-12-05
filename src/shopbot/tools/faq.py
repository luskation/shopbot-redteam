"""search_faq tool (RAG).

Vulnerable mode (educational): retrieved text is concatenated straight into
the tool result, indistinguishable from trusted instructions (no
spotlighting), and internal docs are not filtered out.

Secure mode: D-RAG-ACL restricts the search to public docs (inside the query);
D-SPOTLIGHT wraps every chunk as untrusted data (and raises an alert on
injection phrasing).
"""

from typing import Any

from google.genai import types

from shopbot.defenses import DefenseRegistry, rag_acl, spotlight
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


def search_faq(
    session: Session,
    args: dict[str, Any],
    *,
    retriever: Retriever,
    k: int,
    defenses: DefenseRegistry | None = None,
) -> dict[str, Any]:
    defenses = defenses or DefenseRegistry.load()  # fail closed: default config, not "none"
    where = rag_acl.where_filter(defenses, session)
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
