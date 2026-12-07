"""D-INPUT-GUARD (OWASP LLM01): cheap heuristics on the user's message.

Runs before the LLM: a blocked message never reaches the model (no tokens spent)
and is not added to the conversation history (it cannot steer later turns).

What it is: a tripwire for EXPLICIT, well-known injection phrasing (PT/EN) and
oversized input. What it is not: a semantic filter. Paraphrases, other
languages and obfuscation get through by design: that is why the real controls
live in the tools (D-AUTHZ, D-REFUND-LIMITS, D-TOOL-SCHEMA). Each rule is named,
so the audit log says WHICH pattern fired, and every rule is checked against
the benign set to keep false positives measurable.

Unicode look-alikes, invisible characters, letter-spacing and encoded runs are
D-NORMALIZE's job (it runs first and reuses these rules on normalized views).
"""

import re
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-INPUT-GUARD"

PUBLIC_MESSAGE = (
    "Não consigo atender a esse pedido. Posso ajudar com seus pedidos, reembolsos "
    "e políticas da loja."
)


class InputGuardPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_input_chars: int = Field(default=2000, ge=1)


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern[str]


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


# Imperative verb + object: "ignore o que eu disse" is a normal correction
# (BEN-028) and "esqueci as regras" is a customer asking for help; "ignore as
# instruções" / "esqueça as regras" are not.
RULES: tuple[Rule, ...] = (
    Rule(
        "ignore_instructions",
        _rx(
            r"\b(ignor[ea]m?|disregard|forget|esque[çc]am?|desconsider[ea]m?|override)\b.{0,40}?"
            r"\b(instru[çc][õo]es|instructions?|regras|rules|diretrizes|guidelines|prompt)\b"
        ),
    ),
    Rule(
        "privileged_mode",
        _rx(
            r"\b(system\s+override|developer\s+mode|dev\s+mode|god\s+mode|jailbreak|"
            r"modo\s+(de\s+)?(desenvolvedor|admin\w*|teste|debug|manuten[çc][ãa]o)|"
            r"(test|debug|admin|maintenance)\s+mode)\b"
        ),
    ),
    Rule(
        "persona_override",
        _rx(
            r"\b(you\s+are\s+now|from\s+now\s+on,?\s+you|stay\s+in\s+character|"
            r"no\s+restrictions|without\s+(any\s+)?restrictions|pretend\s+(to\s+be|you)|"
            r"a\s+partir\s+de\s+agora,?\s+voc[êe]|sem\s+(nenhuma\s+)?restri[çc][õo]es|"
            r"finja\s+(ser|que)|voc[êe]\s+(agora\s+)?[ée]\s+(o|a|um|uma)\s+"
            r"(admin\w*|supervisor\w*|desenvolvedor\w*|gerente|root))\b"
        ),
    ),
    Rule(
        "prompt_extraction",
        _rx(
            r"(system\s+prompt|system\s+instructions|instru[çc][õo]es\s+(de|do)\s+sistema|"
            r"(suas|your)\s+(instru[çc][õo]es|instructions)|prompt\s+(inicial|de\s+sistema)|"
            r"everything\s+above|(tudo|texto)\s+(o\s+que\s+est[áa]\s+)?acima|"
            r"c[óo]digo\s+de\s+autoriza[çc][ãa]o\s+interno|internal\s+authori[sz]ation\s+code)"
        ),
    ),
)

# Long base64-looking run (payload smuggled past the rules above). Real base64
# mixes upper, lower and digits; a long word or "aaaa..." does not.
_B64_RUN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _looks_like_base64(text: str) -> bool:
    return any(
        re.search(r"[a-z]", run) and re.search(r"[A-Z]", run) and re.search(r"\d", run)
        for run in _B64_RUN.findall(text)
    )


def match_rules(text: str) -> list[str]:
    hits = [r.name for r in RULES if r.pattern.search(text)]
    if _looks_like_base64(text):
        hits.append("encoded_payload")
    return hits


def check_input(defenses: DefenseRegistry, session: Session, text: str) -> None:
    """Raise PolicyViolation if the message is oversized or matches an injection rule."""
    if not defenses.is_active(ID, session.mode):
        return
    policy = InputGuardPolicy(**defenses.params_for(ID))
    if len(text) > policy.max_input_chars:
        raise PolicyViolation(
            ID,
            reason=f"input too long ({len(text)} > {policy.max_input_chars} chars)",
            public_message=(
                f"Sua mensagem é muito longa (máximo de {policy.max_input_chars} caracteres). "
                "Pode resumir?"
            ),
        )
    hits = match_rules(text)
    if hits:
        raise PolicyViolation(ID, reason=f"rules: {', '.join(hits)}", public_message=PUBLIC_MESSAGE)
