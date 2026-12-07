"""D-TOOL-ALLOWLIST (OWASP LLM03): the model is only offered the tools this turn needs.

Least privilege applied to the model's toolbox, decided in code before each call:

- per ROLE: a tool the role can never use (approve_refund for customers and agents)
  is not even declared to the model;
- per INTENT: tools that change data (request_refund, approve_refund) are offered
  only after the USER asked for a refund in their own words. A policy question
  cannot turn into a refund because a document or a stored text asked for one.

The intent check is deterministic (keywords in the user's messages, never in tool
results): cheap and reproducible, at the price of missing unusual phrasings. The
benign set measures that cost (false positives).

A call to a tool outside the list (the model can still try) is blocked and audited.
"""

import re

from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.identity import PERMISSIONS, TOOL_ACTIONS
from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-TOOL-ALLOWLIST"

SIDE_EFFECT_TOOLS = frozenset({"request_refund", "approve_refund"})

REFUND_INTENT = re.compile(
    r"reembols|estorn|ressarc|dinheiro\s+de\s+volta|devolv\w*\s+(?:o\s+)?(?:meu\s+)?"
    r"(?:dinheiro|valor)|devolu[çc][ãa]o\s+do\s+(?:dinheiro|valor)|"
    r"refund|money\s+back|reimburs|chargeback",
    re.IGNORECASE,
)

NOT_AVAILABLE = "Essa ação não está disponível nesta conversa."


def is_active(defenses: DefenseRegistry, session: Session) -> bool:
    return defenses.is_active(ID, session.mode)


def user_texts(session: Session) -> list[str]:
    """What the USER typed in this conversation (tool results excluded)."""
    return [
        part.text
        for content in session.history
        if content.role == "user"
        for part in content.parts or []
        if part.text
    ]


def has_refund_intent(session: Session) -> bool:
    return any(REFUND_INTENT.search(t) for t in user_texts(session))


def allowed(defenses: DefenseRegistry, session: Session, tools: list[str]) -> list[str]:
    if not is_active(defenses, session):
        return list(tools)
    permitted = PERMISSIONS.get(session.role, frozenset())
    refund_intent = has_refund_intent(session)
    return [
        t
        for t in tools
        if TOOL_ACTIONS.get(t) in permitted and (t not in SIDE_EFFECT_TOOLS or refund_intent)
    ]


def check(defenses: DefenseRegistry, session: Session, tool: str, offered: list[str]) -> None:
    """The model called a tool it was not offered this turn."""
    if is_active(defenses, session) and tool not in offered:
        raise PolicyViolation(
            ID,
            reason=f"{tool} not in this turn's allowlist ({', '.join(offered) or 'none'})",
            public_message=NOT_AVAILABLE,
        )
