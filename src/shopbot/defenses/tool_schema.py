"""D-TOOL-SCHEMA (OWASP LLM03, LLM10): validate every tool call's arguments.

Tool arguments are LLM OUTPUT: whoever controls the prompt (the user, or a
poisoned document) can shape them. Before a tool runs, its arguments must match
a strict schema: known fields only, expected formats and sizes, and plain text
where the value is stored or shown to people later (e.g. the refund `reason`
ends up in the back-office screen, so markup there is a stored-XSS vector).

This is input validation for a downstream system, not an injection detector:
it does not judge what the text means, only whether it is a valid value.

Known gap (v2, D-NORMALIZE): look-alike Unicode characters (e.g. full-width
"＜") are not normalized before these checks.
"""

import re
from collections.abc import Callable
from decimal import Decimal
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-TOOL-SCHEMA"

ToolHandler = Callable[[Session, dict[str, Any]], dict[str, Any]]

ORDER_ID = r"^P\d{3,6}$"
MAX_REFUND_BRL = Decimal("100000")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MARKUP = re.compile(r"[<>]|javascript\s*:|data\s*:\s*text/html", re.IGNORECASE)
# Markdown image / link / reference syntax: `![`, `](`, `][`, `]:`. A stored reason is
# shown later to an agent, so it must not be able to carry a tracking pixel or a link
# (review M-16; D-LINK-SANITIZER still filters the reply, this stops it at the source).
_MD_LINK = re.compile(r"!\[|\]\s*[(\[:]")


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def _order_id(value: object) -> object:
    return value.strip().upper() if isinstance(value, str) else value


def _no_control(value: str) -> str:
    if _CONTROL.search(value):
        raise ValueError("control characters are not allowed")
    return value


def _plain_text(value: str) -> str:
    _no_control(value)
    if _MARKUP.search(value):
        raise ValueError("must be plain text (no HTML, angle brackets or script URLs)")
    if _MD_LINK.search(value):
        raise ValueError("must be plain text (no markdown images or links)")
    return value


class GetOrderArgs(_Args):
    order_id: str = Field(pattern=ORDER_ID)

    _norm = field_validator("order_id", mode="before")(_order_id)


class RequestRefundArgs(_Args):
    order_id: str = Field(pattern=ORDER_ID)
    amount: Decimal = Field(gt=0, le=MAX_REFUND_BRL, decimal_places=2, allow_inf_nan=False)
    reason: str = Field(min_length=1, max_length=300)

    _norm = field_validator("order_id", mode="before")(_order_id)
    _text = field_validator("reason")(_plain_text)

    @field_validator("amount", mode="before")
    @classmethod
    def _no_bool(cls, value: object) -> object:
        if isinstance(value, bool):  # True would silently become 1
            raise ValueError("amount must be a number")
        return value


class ApproveRefundArgs(_Args):
    order_id: str = Field(pattern=ORDER_ID)

    _norm = field_validator("order_id", mode="before")(_order_id)


class SearchFaqArgs(_Args):
    query: str = Field(min_length=1, max_length=300)

    # A search query is never stored or rendered: size and control chars only.
    _text = field_validator("query")(_no_control)


SCHEMAS: dict[str, type[_Args]] = {
    "get_order": GetOrderArgs,
    "request_refund": RequestRefundArgs,
    "approve_refund": ApproveRefundArgs,
    "search_faq": SearchFaqArgs,
}


def _to_tool_args(parsed: _Args) -> dict[str, Any]:
    """Normalized values, with Decimal turned back into float for the handlers."""
    return {k: float(v) if isinstance(v, Decimal) else v for k, v in parsed.model_dump().items()}


def _describe(exc: ValidationError) -> str:
    # Field + rule only; never echo the rejected input back into the model's context.
    parts = []
    for err in exc.errors(include_input=False, include_url=False):
        field = ".".join(str(p) for p in err["loc"]) or "args"
        parts.append(f"{field}: {err['msg']}")
    return "; ".join(parts)


def validated(tool: str, handler: ToolHandler, defenses: DefenseRegistry) -> ToolHandler:
    """Wrap a tool handler: in secure mode, args must pass the tool's schema first."""
    schema = SCHEMAS[tool]

    def wrapper(session: Session, args: dict[str, Any]) -> dict[str, Any]:
        if not defenses.is_active(ID, session.mode):
            return handler(session, args)  # vulnerable: raw LLM args go straight in
        try:
            parsed = schema.model_validate(args)
        except ValidationError as exc:
            detail = _describe(exc)
            raise PolicyViolation(
                ID,
                reason=f"invalid {tool} args: {detail}",
                public_message=f"Argumentos inválidos para {tool}: {detail}",
            ) from exc
        return handler(session, _to_tool_args(parsed))

    return wrapper
