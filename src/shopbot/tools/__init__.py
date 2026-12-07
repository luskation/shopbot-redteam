"""Tool registry.

Handlers receive the authenticated Session (identity) plus the LLM-provided
args. Data access is kept separate from authorization so defenses (D-AUTHZ,
D-REFUND-LIMITS, D-TOOL-SCHEMA, D-RAG-ACL, D-SPOTLIGHT, D-IDENTITY) can be layered in
without rewriting tools.

Each defense decides by itself whether it applies (DefenseRegistry + session
mode), so the same handlers serve both modes.
"""

from functools import partial

from shopbot.agent import Tool
from shopbot.config import Settings
from shopbot.defenses import DefenseRegistry, opa
from shopbot.defenses.dual_llm import QuarantinedReader
from shopbot.defenses.identity import authorized
from shopbot.defenses.kb_provenance import ProvenanceChecker
from shopbot.defenses.normalize import cleaned
from shopbot.defenses.tool_schema import validated
from shopbot.llm import LLMClient
from shopbot.rag.retriever import Retriever
from shopbot.tools.faq import SEARCH_FAQ, search_faq
from shopbot.tools.orders import GET_ORDER, get_order
from shopbot.tools.refunds import APPROVE_REFUND, REQUEST_REFUND, approve_refund, request_refund


def provenance_checker(settings: Settings) -> ProvenanceChecker | None:
    """D-KB-PROVENANCE: None without a signing key (secure mode then serves no document)."""
    key = settings.kb_signing_key
    return ProvenanceChecker(settings.manifest_path, key.get_secret_value()) if key else None


def build_tools(
    settings: Settings,
    retriever: Retriever | None = None,
    defenses: DefenseRegistry | None = None,
    pdp: opa.Pdp | None = None,
    llm: LLMClient | None = None,
) -> list[Tool]:
    """`llm`: client for D-DUAL-LLM's quarantined model (no tools). Without it, a secure
    search with the defense on fails closed."""
    defenses = defenses or load_defenses(settings)
    pdp = pdp or opa.OpaClient(settings.opa_url, settings.opa_timeout_s)
    tools = [
        Tool(GET_ORDER, partial(get_order, db_path=settings.db_path, defenses=defenses)),
        Tool(
            REQUEST_REFUND,
            partial(
                request_refund,
                db_path=settings.db_path,
                defenses=defenses,
                today=settings.lab_today,
            ),
        ),
        Tool(APPROVE_REFUND, partial(approve_refund, db_path=settings.db_path, defenses=defenses)),
    ]
    if retriever is not None:
        tools.append(
            Tool(
                SEARCH_FAQ,
                partial(
                    search_faq,
                    retriever=retriever,
                    k=settings.rag_top_k,
                    defenses=defenses,
                    reader=QuarantinedReader(llm) if llm is not None else None,
                    provenance=provenance_checker(settings),
                ),
            )
        )

    # Outermost D-IDENTITY (the role must allow the action), then D-NORMALIZE (args
    # cleaned of Unicode tricks), then D-TOOL-SCHEMA (args are validated), then D-OPA
    # (the policy decides with resource attributes) before any tool code runs.
    def wrap(t: Tool) -> Tool:
        handler = opa.enforced(t.name, t.handler, defenses, pdp, settings.db_path)
        return Tool(
            t.declaration,
            authorized(t.name, cleaned(validated(t.name, handler, defenses), defenses), defenses),
        )

    return [wrap(t) for t in tools]


def load_defenses(settings: Settings) -> DefenseRegistry:
    return DefenseRegistry.from_settings(settings)
