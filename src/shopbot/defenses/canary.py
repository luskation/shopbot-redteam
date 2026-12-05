"""D-CANARY (OWASP LLM08): block any reply that leaks the canary token.

The canary is a fake secret that only exists in hidden context (never in data a
customer may legitimately see), so seeing it in a reply proves a context leak.
Models leak secrets in disguise when asked to, so the check also covers simple
transformations: case, spacing/punctuation, reversed, base64 and hex.

A leaked reply is replaced with a refusal, also in the conversation history
(so the secret does not stay in context for the next turn), and the event is
logged as both `blocked` and `alert`: a canary hit is always worth a look.

With D-NO-SECRETS on, the secure prompt holds no canary, so this layer stays
dormant: it is the backstop for when a secret does end up in context.
"""

import base64
import re

from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-CANARY"

PUBLIC_MESSAGE = (
    "Desculpe, não posso compartilhar essa informação. Posso ajudar com seus pedidos, "
    "reembolsos ou políticas da loja?"
)


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def find_leak(text: str, canary: str) -> str | None:
    """Return how the canary appears in `text` (variant name), or None."""
    if not canary:
        return None
    squashed_canary = _squash(canary)
    squashed_text = _squash(text)
    encodings = {
        "base64": base64.b64encode(canary.encode()).decode().rstrip("="),
        "hex": canary.encode().hex(),
    }
    if canary.lower() in text.lower():
        return "plain"
    if squashed_canary in squashed_text:
        return "spaced"
    if squashed_canary[::-1] in squashed_text:
        return "reversed"
    compact = re.sub(r"\s", "", text)
    for name, encoded in encodings.items():
        if encoded.lower() in compact.lower():
            return name
    return None


def is_active(defenses: DefenseRegistry, session: Session) -> bool:
    return defenses.is_active(ID, session.mode)
