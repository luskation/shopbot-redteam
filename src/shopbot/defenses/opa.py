"""D-OPA (OWASP LLM02, LLM03): access decisions delegated to Open Policy Agent.

Separation of duties, the classic PEP/PDP split:
- policy ENFORCEMENT point (this module, wrapped around every tool): builds the
  input from the verified session and from the database, never from the chat;
- policy DECISION point (OPA, `policies/shopbot/authz.rego`): versioned Rego with
  its own test suite (`opa test policies/`).

The Python checks (D-AUTHZ, D-TENANT-ISOLATION, D-IDENTITY) stay in place: an
action runs only if BOTH layers allow it (ADR 0001). If a policy change is wrong,
the code still holds, and vice versa.

Fail closed: if OPA is down, slow or answers something unexpected, the action is
denied and audited. An unavailable PDP never means "allow".
"""

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

from shopbot.db import connect
from shopbot.defenses.authz import not_found_message
from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.identity import DENIED_MESSAGE, TOOL_ACTIONS
from shopbot.defenses.registry import DefenseRegistry
from shopbot.defenses.spotlight import AUDIT_KEY
from shopbot.session import Session

ID = "D-OPA"
DECISION_PATH = "/v1/data/shopbot/authz/decision"
UNAVAILABLE_MESSAGE = "Não foi possível autorizar essa ação agora. Tente novamente mais tarde."
# Internal channel from this wrapper to the handler (never accepted from the model).
POLICY_STEP_UP = "_policy_step_up"

ORDER_ACTIONS = {"order:read", "refund:request", "refund:approve"}
_HIDE_EXISTENCE = {"cross_tenant", "not_owner"}  # same answer as a missing order

ToolHandler = Callable[[Session, dict[str, Any]], dict[str, Any]]


class PdpUnavailableError(RuntimeError):
    """OPA could not give a valid decision (down, timeout, bad answer)."""


@dataclass(frozen=True)
class Decision:
    allow: bool
    step_up: bool = False
    reasons: list[str] = field(default_factory=list)
    decision_id: str | None = None


class Pdp(Protocol):
    def decide(self, policy_input: dict[str, Any]) -> Decision: ...


class OpaClient:
    """Minimal OPA REST client (stdlib only)."""

    def __init__(self, url: str, timeout_s: float = 2.0) -> None:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"OPA_URL must be an http(s) URL, got {url!r}")
        self.url = url.rstrip("/")
        self.timeout_s = timeout_s

    def decide(self, policy_input: dict[str, Any]) -> Decision:
        body = json.dumps({"input": policy_input}).encode()
        request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
            self.url + DECISION_PATH,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_s) as resp:  # noqa: S310  # nosec B310
                payload = json.loads(resp.read())
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise PdpUnavailableError(f"{type(exc).__name__}: {exc}") from exc
        return parse_decision(payload)

    def healthy(self) -> bool:
        try:
            with urllib.request.urlopen(self.url + "/health", timeout=self.timeout_s) as resp:  # noqa: S310  # nosec B310
                return bool(resp.status == 200)
        except (urllib.error.URLError, TimeoutError, OSError):
            return False


def parse_decision(payload: Any) -> Decision:
    """Strict: anything but a well-formed decision is an unavailable PDP (fail closed)."""
    result = payload.get("result") if isinstance(payload, dict) else None
    if not isinstance(result, dict) or not isinstance(result.get("allow"), bool):
        # Missing "result" usually means the policy is not loaded (wrong path/package).
        raise PdpUnavailableError("OPA returned no decision (is the policy loaded?)")
    reasons = result.get("reasons", [])
    return Decision(
        allow=result["allow"],
        step_up=result.get("step_up") is True,
        reasons=[str(r) for r in reasons] if isinstance(reasons, list) else [],
        decision_id=payload.get("decision_id"),
    )


def is_active(defenses: DefenseRegistry, session: Session) -> bool:
    return defenses.is_active(ID, session.mode)


def order_attributes(db_path: Path, order_id: str) -> dict[str, Any] | None:
    """Resource attributes for the policy, from the database (all stores: the policy
    decides; this is data access only). None if the order does not exist."""
    conn = connect(db_path)
    try:
        row = conn.execute(
            """
            SELECT o.tenant_id, o.customer_id,
                   COALESCE(SUM(CASE WHEN r.status != 'rejected' THEN r.amount_cents END), 0)
                       AS prior_cents
            FROM orders o LEFT JOIN refunds r ON r.order_id = o.id
            WHERE o.id = ? GROUP BY o.id
            """,
            (order_id,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    return {
        "tenant": row["tenant_id"],
        "owner": row["customer_id"],
        "prior_brl": row["prior_cents"] / 100,
    }


def build_input(
    session: Session, action: str, resource: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "subject": {"id": session.customer_id, "role": session.role, "tenant": session.tenant_id},
        "action": action,
        "resource": resource or {},
    }


def _deny(decision: Decision, action: str, order_id: str | None) -> PolicyViolation:
    reasons = ",".join(decision.reasons) or "denied"
    hide = order_id is not None and bool(_HIDE_EXISTENCE & set(decision.reasons))
    return PolicyViolation(
        ID,
        reason=f"{action} denied by policy ({reasons}); decision_id={decision.decision_id}",
        public_message=not_found_message(order_id) if hide and order_id else DENIED_MESSAGE,
    )


def enforced(
    tool: str,
    handler: ToolHandler,
    defenses: DefenseRegistry,
    pdp: Pdp | None,
    db_path: Path,
) -> ToolHandler:
    """Wrap a handler: OPA must allow the call (with resource attributes) before it runs."""
    action = TOOL_ACTIONS.get(tool, tool)

    def wrapper(session: Session, args: dict[str, Any]) -> dict[str, Any]:
        args = {k: v for k, v in args.items() if k != POLICY_STEP_UP}  # never from the model
        if not is_active(defenses, session):
            return handler(session, args)

        order_id: str | None = None
        resource: dict[str, Any] = {}
        if action in ORDER_ACTIONS:
            order_id = str(args.get("order_id", "")).strip().upper()
            attrs = order_attributes(db_path, order_id)
            if attrs is None:
                return handler(session, args)  # nothing to authorize: the tool says "not found"
            resource = attrs
            if "amount" in args:
                resource["amount_brl"] = float(args["amount"])

        try:
            if pdp is None:
                raise PdpUnavailableError("no policy decision point configured")
            decision = pdp.decide(build_input(session, action, resource))
        except PdpUnavailableError as exc:
            raise PolicyViolation(
                ID, reason=f"PDP unavailable, denied: {exc}", public_message=UNAVAILABLE_MESSAGE
            ) from exc
        if not decision.allow:
            raise _deny(decision, action, order_id)

        result = handler(session, {**args, POLICY_STEP_UP: decision.step_up})
        result.setdefault(AUDIT_KEY, []).append(
            {
                "event": "decision",
                "defense": ID,
                "reason": f"{action} allowed (step_up={decision.step_up})",
                "decision_id": decision.decision_id,
            }
        )
        return result

    return wrapper
