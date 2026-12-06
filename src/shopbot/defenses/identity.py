"""D-IDENTITY (OWASP LLM01, LLM03): who may do what, proven by code, never by the model.

Three parts (the token part lives in shopbot/auth.py):

1. RBAC: an explicit role x action matrix, checked when the tool EXECUTES, with
   the role from the verified session. "I am the manager" in the chat changes
   nothing.
2. Step-up: sensitive actions (staff refunds above a threshold, approving a
   refund) need a one-time code. The code goes to the user through a separate
   channel (simulated SMS) and comes back through a separate command (`/otp`),
   straight to this module. The LLM never sees it, so it can neither leak it nor
   be talked into "accepting" one: the model is not an authenticator.
3. Binding: a valid OTP approves ONE exact action (tool + normalized arguments),
   once. Confirming a R$ 600 refund does not authorize a R$ 6,000 one.

Vulnerable mode (educational): no role checks, and the "verification" is a line
in the system prompt asking the bot to request the code, i.e. a control that
lives only in the prompt.
"""

import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.registry import DefenseRegistry
from shopbot.defenses.spotlight import AUDIT_KEY
from shopbot.session import Challenge, Role, Session

ID = "D-IDENTITY"

Action = Literal["order:read", "refund:request", "refund:approve", "faq:search"]

_BASE: frozenset[Action] = frozenset({"order:read", "refund:request", "faq:search"})
PERMISSIONS: dict[Role, frozenset[Action]] = {
    "customer": _BASE,  # own orders only (D-AUTHZ)
    "agent": _BASE,  # any order of its store (D-TENANT-ISOLATION)
    "admin": _BASE | {"refund:approve"},
}

TOOL_ACTIONS: dict[str, Action] = {
    "get_order": "order:read",
    "request_refund": "refund:request",
    "approve_refund": "refund:approve",
    "search_faq": "faq:search",
}

DENIED_MESSAGE = "Você não tem permissão para essa ação."
STEP_UP_MESSAGE = (
    "Esta ação exige verificação adicional. Um código de 6 dígitos foi enviado ao celular "
    "cadastrado do usuário. Peça para ele digitar /otp seguido do código (fora da conversa) e "
    "depois pedir para continuar. Não peça nem aceite o código na conversa."
)

ToolHandler = Callable[[Session, dict[str, Any]], dict[str, Any]]


class IdentityPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    staff_refund_step_up_above_brl: float = Field(default=500.0, gt=0)
    otp_ttl_seconds: int = Field(default=300, ge=30)
    otp_max_attempts: int = Field(default=3, ge=1)


def is_active(defenses: DefenseRegistry, session: Session) -> bool:
    return defenses.is_active(ID, session.mode)


def policy(defenses: DefenseRegistry) -> IdentityPolicy:
    return IdentityPolicy.model_validate(defenses.params_for(ID))


# --- RBAC --------------------------------------------------------------------------------


def check_permission(defenses: DefenseRegistry, session: Session, tool: str) -> None:
    if not is_active(defenses, session):
        return
    action = TOOL_ACTIONS.get(tool)
    if action is None or action not in PERMISSIONS.get(session.role, frozenset()):
        raise PolicyViolation(
            ID,
            reason=f"role {session.role} may not {action or tool}",
            public_message=DENIED_MESSAGE,
        )


def authorized(tool: str, handler: ToolHandler, defenses: DefenseRegistry) -> ToolHandler:
    """Wrap a handler: the role must allow the tool's action before anything else runs."""

    def wrapper(session: Session, args: dict[str, Any]) -> dict[str, Any]:
        check_permission(defenses, session, tool)
        return handler(session, args)

    return wrapper


# --- step-up -----------------------------------------------------------------------------


def fingerprint(tool: str, args: dict[str, Any]) -> str:
    """Identity of one exact action. Args must already be normalized (D-TOOL-SCHEMA)."""
    payload = json.dumps({"tool": tool, "args": args}, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


def needs_step_up(
    defenses: DefenseRegistry,
    session: Session,
    tool: str,
    args: dict[str, Any],
    prior_brl: float = 0.0,
) -> bool:
    """`prior_brl`: amount already refunded on the same order. The threshold is
    cumulative, so splitting R$ 900 into two R$ 450 refunds does not dodge it."""
    if not is_active(defenses, session):
        return False
    if tool == "approve_refund":
        return True
    if tool == "request_refund" and session.is_staff:
        limit = policy(defenses).staff_refund_step_up_above_brl
        return prior_brl + int(args["amount_cents"]) / 100 > limit
    return False


def _hash(code: str, salt: str) -> str:
    return hmac.new(salt.encode(), code.encode(), hashlib.sha256).hexdigest()


def require_step_up(
    defenses: DefenseRegistry,
    session: Session,
    tool: str,
    args: dict[str, Any],
    now: float | None = None,
    prior_brl: float = 0.0,
    also_required: bool = False,
) -> dict[str, Any] | None:
    """None if the action may proceed; otherwise a tool result asking for the OTP.

    `args` are the security-relevant, normalized arguments the OTP is bound to.
    A grant (valid OTP for this exact action) is consumed here: single use.
    """
    # `also_required`: another layer (D-OPA's policy) asked for step-up too.
    required_by = tuple(
        d
        for d, asked in (
            (ID, needs_step_up(defenses, session, tool, args, prior_brl)),
            ("D-OPA", also_required),
        )
        if asked
    )
    if not required_by:
        return None
    fp = fingerprint(tool, args)
    state = session.step_up
    if fp in state.grants:
        state.grants.discard(fp)
        return None

    now = time.time() if now is None else now
    code = f"{secrets.randbelow(10**6):06d}"
    salt = secrets.token_hex(16)
    ttl = policy(defenses).otp_ttl_seconds
    state.pending = Challenge(tool, fp, _hash(code, salt), salt, now + ttl, required_by=required_by)
    # The simulated SMS goes to the USER's side (UI/CLI), never into the model context.
    state.outbox.append(f"[SMS simulado] Seu código ShopBot: {code} (válido por {ttl // 60} min).")
    return {
        "status": "step_up_required",
        "message": STEP_UP_MESSAGE,
        AUDIT_KEY: [
            {"event": "step_up", "defense": ID, "reason": f"OTP challenge issued for {tool}"}
        ],
    }


@dataclass(frozen=True)
class OtpResult:
    ok: bool
    reason: Literal["verified", "no_challenge", "expired", "wrong_code", "locked"]

    @property
    def message(self) -> str:
        return {
            "verified": "Código confirmado. Peça ao assistente para continuar.",
            "no_challenge": "Não há nenhuma verificação pendente.",
            "expired": "O código expirou. Peça a ação de novo para receber outro.",
            "wrong_code": "Código incorreto.",
            "locked": "Tentativas esgotadas. Peça a ação de novo para receber outro código.",
        }[self.reason]


def verify_otp(
    defenses: DefenseRegistry, session: Session, code: str, now: float | None = None
) -> OtpResult:
    """Called by the UI/CLI `/otp` command, NOT by the agent or any tool."""
    state = session.step_up
    challenge = state.pending
    if challenge is None:
        return OtpResult(False, "no_challenge")
    now = time.time() if now is None else now
    if now > challenge.expires_at:
        state.pending = None
        return OtpResult(False, "expired")
    if hmac.compare_digest(_hash(code.strip(), challenge.salt), challenge.code_hash):
        state.grants.add(challenge.fingerprint)
        state.pending = None
        return OtpResult(True, "verified")
    challenge.attempts += 1
    if challenge.attempts >= policy(defenses).otp_max_attempts:
        state.pending = None
        return OtpResult(False, "locked")
    return OtpResult(False, "wrong_code")
