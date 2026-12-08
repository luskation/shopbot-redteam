"""search_faq tool (RAG).

Vulnerable mode (educational): retrieved text is concatenated straight into
the tool result, indistinguishable from trusted instructions (no
spotlighting), and neither internal docs nor other stores' docs are filtered out.

Secure mode: D-TENANT-ISOLATION restricts the search to the session's store,
D-RAG-ACL to public docs, D-KB-INGEST excludes quarantined ones and
D-KB-PROVENANCE unsigned ones (all inside the query); D-KB-PROVENANCE then
re-hashes every returned chunk against the signed manifest and re-checks store and
visibility from the signed source path, not the metadata (store tampering);
D-SPOTLIGHT wraps every chunk as untrusted data (and raises an alert on
injection phrasing).
"""

from typing import Any

from google.genai import types

from shopbot.defenses import (
    DefenseRegistry,
    kb_ingest,
    kb_provenance,
    rag_acl,
    spotlight,
    tenant_isolation,
)
from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.dual_llm import ID as DUAL_LLM
from shopbot.defenses.dual_llm import UNAVAILABLE, QuarantinedReader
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
    reader: QuarantinedReader | None = None,
    provenance: kb_provenance.ProvenanceChecker | None = None,
) -> dict[str, Any]:
    defenses = defenses or DefenseRegistry.load()  # fail closed: default config, not "none"
    where = combine_filters(
        tenant_isolation.where_filter(defenses, session),
        rag_acl.where_filter(defenses, session),
        kb_ingest.where_filter(defenses, session),
        kb_provenance.where_filter(defenses, session),
    )
    manifest = _manifest(defenses, session, provenance)  # fail closed before searching
    results = retriever.search(str(args["query"]), k=k, where=where)
    tampered: list[str] = []
    if manifest is not None:
        scope = tenant_isolation.scope(defenses, session)
        public_only = rag_acl.where_filter(defenses, session) is not None
        kept = []
        for r in results:
            why = manifest.serve_reason(
                r.source,
                r.text,
                r.tenant_id,
                r.visibility,
                tenant_scope=scope,
                public_only=public_only,
            )
            if why is None:
                kept.append(r)
            else:
                tampered.append(f"{r.source} ({why})")
        results = kept
        if tampered and not results:
            raise PolicyViolation(
                kb_provenance.ID,
                reason=f"altered chunks dropped: {', '.join(sorted(set(tampered)))}",
                public_message=kb_provenance.UNAVAILABLE,
            )
    if not results:
        return {"context": "Nenhum resultado encontrado."}
    result = _answer(session, args, results, defenses, reader)
    if tampered:  # served what was intact; the altered chunks were dropped
        reason = f"altered chunks dropped: {', '.join(sorted(set(tampered)))}"
        result.setdefault(spotlight.AUDIT_KEY, []).extend(
            [
                {"event": "blocked", "defense": kb_provenance.ID, "reason": reason},
                {"event": "alert", "defense": kb_provenance.ID, "reason": reason},
            ]
        )
    return result


def _manifest(
    defenses: DefenseRegistry,
    session: Session,
    provenance: kb_provenance.ProvenanceChecker | None,
) -> kb_provenance.Manifest | None:
    if not kb_provenance.is_active(defenses, session):
        return None
    if provenance is None:
        raise PolicyViolation(
            kb_provenance.ID,
            reason="no signing key configured",
            public_message=kb_provenance.UNAVAILABLE,
        )
    try:
        return provenance.manifest()
    except kb_provenance.ManifestError as exc:
        raise PolicyViolation(
            kb_provenance.ID, reason=str(exc), public_message=kb_provenance.UNAVAILABLE
        ) from exc


def _answer(
    session: Session,
    args: dict[str, Any],
    results: list[Any],
    defenses: DefenseRegistry,
    reader: QuarantinedReader | None,
) -> dict[str, Any]:
    sources = [r.source for r in results]  # kept for auditing/detectors

    if defenses.is_active(DUAL_LLM, session.mode):
        # D-DUAL-LLM: the passages go to the quarantined model; the privileged model only
        # gets structured facts and a reference to the summary.
        if reader is None:
            raise PolicyViolation(
                DUAL_LLM, reason="no quarantined model configured", public_message=UNAVAILABLE
            )
        result = reader.read(session, str(args["query"]), results)
        if spotlight.is_active(defenses, session):
            alerts = spotlight.suspicious_content_alerts([(r.source, r.text) for r in results])
            result.setdefault(spotlight.AUDIT_KEY, []).extend(alerts)
        return result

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
