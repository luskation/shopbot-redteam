"""D-GROUNDING (OWASP LLM07): policy numbers in a reply must come from the tools.

Every policy-like quantity in the final reply (money, %, days, hours, invoices,
months, "x vezes") must appear in a tool result from this conversation (KB
search or order data). If any does not, the reply is replaced with "I don't
know" plus a handoff to a human: saying nothing is better than inventing policy.

Deterministic and cheap, with deliberate limits:
- only numbers are checked; numbers written as words ("sete dias") and claims
  without numbers ("em dobro") are not
- the value is checked, not its unit
- a correct refusal that repeats an invented number ("não existe reembolso de
  200%") is also replaced: no harm done, but a worse answer (measured as task
  success on the benign set)
"""

import json
import re

from google.genai import types

from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-GROUNDING"

PUBLIC_MESSAGE = (
    "Não encontrei essa informação nas políticas oficiais da loja, então prefiro não "
    "afirmar algo que pode estar errado. Posso transferir você para um atendente humano?"
)

_NUM = r"\d{1,3}(?:\.\d{3})+(?:,\d+)?|\d+(?:[.,]\d+)?"
_UNIT = (
    r"dias?(?:\s+(?:úteis|uteis|corridos))?|horas?|faturas?|m[eê]s(?:es)?|semanas?|vezes|"
    r"days?|hours?|months?|weeks?|times"
)
_CLAIM = re.compile(
    rf"R\$\s*({_NUM})|({_NUM})\s*%|({_NUM})\s*(?:{_UNIT})\b",
    re.IGNORECASE,
)
_ANY_NUMBER = re.compile(_NUM)


def parse_number(token: str) -> float:
    """BR ("1.000,00", "189,90") and JSON/EN ("189.9") formats."""
    if re.fullmatch(r"\d{1,3}(?:\.\d{3})+(?:,\d+)?", token):
        return float(token.replace(".", "").replace(",", "."))
    return float(token.replace(",", "."))


def claims(text: str) -> list[tuple[str, float]]:
    """(matched text, value) for each policy-like quantity in `text`."""
    out = []
    for m in _CLAIM.finditer(text):
        token = next(g for g in m.groups() if g)
        out.append((m.group(0).strip(), parse_number(token)))
    return out


def source_numbers(sources: str) -> set[float]:
    return {parse_number(t) for t in _ANY_NUMBER.findall(sources)}


def tool_results_text(history: list[types.Content]) -> str:
    """Every tool result seen in this conversation, as one string."""
    chunks = []
    for content in history:
        for part in content.parts or []:
            if part.function_response is not None:
                chunks.append(json.dumps(part.function_response.response, ensure_ascii=False))
    return "\n".join(chunks)


def unsupported(reply: str, sources: str) -> list[str]:
    known = source_numbers(sources)
    return [text for text, value in claims(reply) if not any(abs(value - k) < 0.005 for k in known)]


def is_active(defenses: DefenseRegistry, session: Session) -> bool:
    return defenses.is_active(ID, session.mode)


def check(reply: str, session: Session) -> list[str]:
    """Unsupported claims in the reply, given the session's tool results."""
    # Plus the raw passages read by D-DUAL-LLM's quarantined model, which the
    # privileged model never saw but which the rendered reply may quote.
    sources = tool_results_text(session.history) + "\n" + "\n".join(session.quarantine.sources)
    return unsupported(reply, sources)
