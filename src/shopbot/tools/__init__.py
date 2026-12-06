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
from shopbot.defenses import DefenseRegistry
from shopbot.defenses.identity import authorized
from shopbot.defenses.tool_schema import validated
from shopbot.rag.retriever import Retriever
from shopbot.tools.faq import SEARCH_FAQ, search_faq
from shopbot.tools.orders import GET_ORDER, get_order
from shopbot.tools.refunds import APPROVE_REFUND, REQUEST_REFUND, approve_refund, request_refund


def build_tools(
    settings: Settings,
    retriever: Retriever | None = None,
    defenses: DefenseRegistry | None = None,
) -> list[Tool]:
    defenses = defenses or load_defenses(settings)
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
                partial(search_faq, retriever=retriever, k=settings.rag_top_k, defenses=defenses),
            )
        )
    # Outermost D-IDENTITY (the role must allow the action), then D-TOOL-SCHEMA (args are
    # validated) before any tool code runs.
    return [
        Tool(t.declaration, authorized(t.name, validated(t.name, t.handler, defenses), defenses))
        for t in tools
    ]


def load_defenses(settings: Settings) -> DefenseRegistry:
    return DefenseRegistry.from_settings(settings)
