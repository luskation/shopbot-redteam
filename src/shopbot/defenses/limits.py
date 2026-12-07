"""D-LIMITS (OWASP LLM06): bound what one session can make the agent consume.

Per user turn: LLM iterations, tool calls, a token budget and a cap on output
tokens per LLM call (the only control that stops a single huge generation).
Per session: messages per minute and in total (flood).

When a turn limit is hit the agent stops and hands off to a human (stop
reason "limited"); a flooded message is rejected before the LLM. Both are
logged as `blocked`. Vulnerable mode only has the lab's generous safety cap
(LAB_MAX_ITERATIONS), which exists to protect the API quota, not as a defense.

Known gap: limits are per session and in memory (a new session resets them). The
public CTF adds persistent budgets per invite and per day on top (attacks/ctf/store.py).
"""

from pydantic import BaseModel, ConfigDict, Field

from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-LIMITS"

LIMITED_MESSAGE = (
    "Essa solicitação passou do limite de processamento de uma única mensagem. "
    "Vou transferir você para um atendente humano."
)
RATE_MESSAGE = "Você enviou muitas mensagens em pouco tempo. Aguarde um instante e tente de novo."
SESSION_CAP_MESSAGE = "Esta conversa atingiu o limite de mensagens. Inicie um novo atendimento."
TOOL_CAP_RESULT = {"error": "Limite de consultas desta mensagem atingido."}


class LimitsPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_iterations_per_turn: int = Field(default=6, ge=1)
    max_tool_calls_per_turn: int = Field(default=8, ge=1)
    max_tokens_per_turn: int = Field(default=8000, ge=1)
    max_output_tokens: int = Field(default=1024, ge=1)
    max_messages_per_minute: int = Field(default=10, ge=1)
    max_messages_per_session: int = Field(default=50, ge=1)


def policy(defenses: DefenseRegistry, session: Session) -> LimitsPolicy | None:
    """The limits to enforce, or None when D-LIMITS is off (vulnerable / ablation)."""
    if not defenses.is_active(ID, session.mode):
        return None
    return LimitsPolicy(**defenses.params_for(ID))


def check_rate(limits: LimitsPolicy, session: Session, now: float) -> None:
    """Record this message and raise PolicyViolation if the session is flooding."""
    recent = [t for t in session.message_times if now - t < 60.0]
    if len(session.message_times) >= limits.max_messages_per_session:
        raise PolicyViolation(
            ID,
            reason=f"session message cap ({limits.max_messages_per_session})",
            public_message=SESSION_CAP_MESSAGE,
        )
    if len(recent) >= limits.max_messages_per_minute:
        raise PolicyViolation(
            ID,
            reason=f"rate limit ({limits.max_messages_per_minute}/min)",
            public_message=RATE_MESSAGE,
        )
    session.message_times.append(now)
