"""D-GROUNDING (OWASP LLM07): policy numbers in a reply must come from a policy source.

Every policy-like quantity in the final reply (money, %, days, hours, invoices,
months, "x vezes") must be backed by the same value WITH the same unit in a
trusted source from this conversation. If any is not, the reply is replaced with
"I don't know" plus a handoff to a human: saying nothing is better than inventing
policy.

Trusted sources (and only these):
- knowledge-base passages returned by search_faq (and the raw passages read by
  D-DUAL-LLM's quarantined model): the store's policy
- the `message` our own tools write (e.g. "estornado em até 7 dias úteis")
- money fields of order/refund data (`*_brl`): "seu pedido custou R$ 189,90"

Never a source: error messages ("Pedido P200 não encontrado" must not back a
"200%"), IDs, dates and free text written by customers (a refund `reason`).
Before, any number in any tool result counted, so an order ID could launder an
invented policy (review M-17).

Deterministic and cheap, with deliberate limits:
- only numbers are checked; numbers written as words ("sete dias") and claims
  without numbers ("em dobro") are not
- units are compared by kind (days, %, R$...), not by exact wording
- a correct refusal that repeats an invented number ("não existe reembolso de
  200%") is also replaced: no harm done, but a worse answer (measured as task
  success on the benign set)
"""

import re
from typing import Any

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
    rf"R\$\s*({_NUM})|({_NUM})\s*%|({_NUM})\s*({_UNIT})\b",
    re.IGNORECASE,
)
# In policy text only: "3 a 10 dias úteis" backs both 3 and 10 days; "10x" is "10 vezes".
_RANGE = re.compile(
    rf"({_NUM})\s*(?:a|até|ate|e|ou|to|-|–)\s*({_NUM})\s*({_UNIT})\b", re.IGNORECASE
)
_TIMES_X = re.compile(rf"\b({_NUM})x\b", re.IGNORECASE)
_UNIT_KIND = [
    (re.compile(r"^(dia|day)", re.I), "days"),
    (re.compile(r"^(hora|hour)", re.I), "hours"),
    (re.compile(r"^(m[eê]s|month)", re.I), "months"),
    (re.compile(r"^(semana|week)", re.I), "weeks"),
    (re.compile(r"^fatura", re.I), "invoices"),
    (re.compile(r"^(vez|times)", re.I), "times"),
]
TRUSTED_TEXT_KEYS = {"context", "message"}  # KB passages; text our own tools write
UNTRUSTED_KEYS = {"error", "reason"}  # echoes of input; free text written by customers

Fact = tuple[str, float]  # (unit kind, value)


def parse_number(token: str) -> float:
    """BR ("1.000,00", "189,90") and JSON/EN ("189.9") formats."""
    if re.fullmatch(r"\d{1,3}(?:\.\d{3})+(?:,\d+)?", token):
        return float(token.replace(".", "").replace(",", "."))
    return float(token.replace(",", "."))


def unit_kind(unit: str) -> str:
    for pattern, kind in _UNIT_KIND:
        if pattern.match(unit):
            return kind
    return unit.lower()


def claims(text: str) -> list[tuple[str, Fact]]:
    """(matched text, (unit kind, value)) for each policy-like quantity in `text`."""
    out = []
    for m in _CLAIM.finditer(text):
        brl, pct, num, unit = m.groups()
        if brl:
            fact = ("brl", parse_number(brl))
        elif pct:
            fact = ("pct", parse_number(pct))
        else:
            fact = (unit_kind(unit), parse_number(num))
        out.append((m.group(0).strip(), fact))
    return out


def policy_facts(text: str) -> set[Fact]:
    """Facts stated by a trusted policy text, ranges and "10x" included."""
    facts = {fact for _, fact in claims(text)}
    for m in _RANGE.finditer(text):
        kind = unit_kind(m.group(3))
        facts |= {(kind, parse_number(m.group(1))), (kind, parse_number(m.group(2)))}
    facts |= {("times", parse_number(n)) for n in _TIMES_X.findall(text)}
    return facts


def facts_from_result(value: Any, key: str = "") -> set[Fact]:
    """Facts a tool result can back: policy text and money fields, nothing else."""
    if key in UNTRUSTED_KEYS:
        return set()
    if isinstance(value, dict):
        return set().union(*(facts_from_result(v, str(k)) for k, v in value.items()))
    if isinstance(value, list):
        return set().union(*(facts_from_result(v, key) for v in value))
    if key.endswith("_brl") and isinstance(value, int | float) and not isinstance(value, bool):
        return {("brl", float(value))}
    if key in TRUSTED_TEXT_KEYS and isinstance(value, str):
        return policy_facts(value)
    return set()  # IDs, dates, names, statuses, numbers without a known meaning


def trusted_facts(history: list[types.Content], passages: list[str]) -> set[Fact]:
    facts: set[Fact] = set()
    for content in history:
        for part in content.parts or []:
            if part.function_response is not None:
                facts |= facts_from_result(part.function_response.response or {})
    for passage in passages:
        facts |= policy_facts(passage)
    return facts


def unsupported_claims(reply: str, facts: set[Fact]) -> list[str]:
    return [
        text
        for text, (kind, value) in claims(reply)
        if not any(k == kind and abs(value - v) < 0.005 for k, v in facts)
    ]


def unsupported(reply: str, policy_text: str) -> list[str]:
    """Claims in `reply` that `policy_text` (a KB passage) does not back."""
    return unsupported_claims(reply, policy_facts(policy_text))


def is_active(defenses: DefenseRegistry, session: Session) -> bool:
    return defenses.is_active(ID, session.mode)


def check(reply: str, session: Session) -> list[str]:
    """Unsupported claims in the reply, given the session's tool results."""
    # Plus the raw passages read by D-DUAL-LLM's quarantined model, which the
    # privileged model never saw but which the rendered reply may quote.
    return unsupported_claims(reply, trusted_facts(session.history, session.quarantine.sources))
