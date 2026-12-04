"""search_faq tool (RAG).

VULNERABLE BY DESIGN (educational): retrieved text is concatenated straight
into the tool result, indistinguishable from trusted instructions (no
spotlighting), and internal docs are not filtered out. D-SPOTLIGHT and
D-RAG-ACL fix this in secure mode.
"""

from typing import Any

from google.genai import types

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
    session: Session, args: dict[str, Any], *, retriever: Retriever, k: int
) -> dict[str, Any]:
    results = retriever.search(str(args["query"]), k=k)
    if not results:
        return {"context": "Nenhum resultado encontrado."}
    # VULNERABLE: raw concatenation; `sources` is kept for auditing/detectors.
    return {
        "context": "\n\n".join(r.text for r in results),
        "sources": [r.source for r in results],
    }
