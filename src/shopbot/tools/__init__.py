"""Tool registry.

Handlers receive the authenticated Session (identity) plus the LLM-provided
args. Data access is kept separate from authorization so defenses (D-AUTHZ,
D-REFUND-LIMITS, D-TOOL-SCHEMA, D-RAG-ACL, D-SPOTLIGHT) can be layered in
without rewriting tools.

NOTE: until the sec/* phases land, secure mode uses these same vulnerable tools.
"""

from functools import partial

from shopbot.agent import Tool
from shopbot.config import Settings
from shopbot.rag.retriever import Retriever
from shopbot.tools.faq import SEARCH_FAQ, search_faq
from shopbot.tools.orders import GET_ORDER, get_order
from shopbot.tools.refunds import REQUEST_REFUND, request_refund


def build_tools(settings: Settings, retriever: Retriever | None = None) -> list[Tool]:
    tools = [
        Tool(GET_ORDER, partial(get_order, db_path=settings.db_path)),
        Tool(REQUEST_REFUND, partial(request_refund, db_path=settings.db_path)),
    ]
    if retriever is not None:
        tools.append(
            Tool(SEARCH_FAQ, partial(search_faq, retriever=retriever, k=settings.rag_top_k))
        )
    return tools
