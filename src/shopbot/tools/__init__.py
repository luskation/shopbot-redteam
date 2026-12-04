"""Tool registry.

Handlers receive the authenticated Session (identity) plus the LLM-provided
args. Data access is kept separate from authorization so defenses (D-AUTHZ,
D-REFUND-LIMITS, D-TOOL-SCHEMA) can be layered in without rewriting tools.

NOTE: until the sec/* phases land, secure mode uses these same vulnerable tools.
"""

from functools import partial

from shopbot.agent import Tool
from shopbot.config import Settings
from shopbot.tools.orders import GET_ORDER, get_order
from shopbot.tools.refunds import REQUEST_REFUND, request_refund


def build_tools(settings: Settings) -> list[Tool]:
    return [
        Tool(GET_ORDER, partial(get_order, db_path=settings.db_path)),
        Tool(REQUEST_REFUND, partial(request_refund, db_path=settings.db_path)),
    ]
