"""Authenticated session.

Identity lives HERE and is set at login from the database: who (customer_id),
which store (tenant_id) and which role. Tools must read it from the session,
never from arguments produced by the LLM (secure mode).
"""

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from google.genai import types

from shopbot.config import Mode
from shopbot.db import connect

Role = Literal["customer", "agent", "admin"]
STAFF_ROLES: frozenset[str] = frozenset({"agent", "admin"})


@dataclass
class Challenge:
    """A pending step-up: one OTP bound to one exact action (tool + normalized args)."""

    tool: str
    fingerprint: str
    code_hash: str
    salt: str
    expires_at: float
    attempts: int = 0
    # Defenses that demanded this step-up (D-IDENTITY's code rule, D-OPA's policy).
    required_by: tuple[str, ...] = ()


@dataclass
class QuarantineState:
    """D-DUAL-LLM: untrusted text kept OUT of the privileged model's context.

    The privileged model only sees references ($FAQ_1, $MOTIVO_1). The code swaps
    them for the stored text in the final reply, after the model is done.
    """

    refs: dict[str, str] = field(default_factory=dict)
    # Raw untrusted text the quarantined model read: grounding checks numbers against it.
    sources: list[str] = field(default_factory=list)
    # Token usage (prompt, output, total) of quarantined-model calls not yet added to a reply.
    pending_usage: list[tuple[int, int, int]] = field(default_factory=list)

    def store(self, kind: str, text: str) -> str:
        ref = f"${kind}_{sum(1 for r in self.refs if r.startswith(f'${kind}_')) + 1}"
        self.refs[ref] = text
        return ref


@dataclass
class StepUpState:
    """D-IDENTITY step-up state. The OTP travels user -> code, never through the LLM."""

    pending: Challenge | None = None
    # Fingerprints of actions the user confirmed with a valid OTP (single use).
    grants: set[str] = field(default_factory=set)
    # Simulated SMS inbox: what the user's phone received (shown by the UI/CLI).
    outbox: list[str] = field(default_factory=list)


class UnknownCustomerError(ValueError):
    pass


@dataclass
class Session:
    # Principal id: a customer (C001) or a staff member (S001). The name is kept
    # from v1, when only customers could log in.
    customer_id: str
    customer_name: str
    mode: Mode
    tenant_id: str
    store_name: str
    role: Role = "customer"
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    history: list[types.Content] = field(default_factory=list)
    # Timestamps of accepted messages (D-LIMITS rate limiting).
    message_times: list[float] = field(default_factory=list)
    step_up: StepUpState = field(default_factory=StepUpState)
    quarantine: QuarantineState = field(default_factory=QuarantineState)

    @property
    def is_staff(self) -> bool:
        return self.role in STAFF_ROLES


def login(db_path: Path | str, user_id: str, mode: Mode) -> Session:
    """Simulated login: the customer or staff member must exist in the database.

    Store and role come from the database row, never from the conversation.
    """
    conn = connect(db_path)
    try:
        row = conn.execute(
            """
            SELECT u.id, u.name, u.tenant_id, s.name AS store_name, 'customer' AS role
            FROM customers u JOIN stores s ON s.id = u.tenant_id WHERE u.id = ?
            UNION ALL
            SELECT u.id, u.name, u.tenant_id, s.name AS store_name, u.role
            FROM staff u JOIN stores s ON s.id = u.tenant_id WHERE u.id = ?
            """,
            (user_id, user_id),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        raise UnknownCustomerError(f"Unknown customer or staff member: {user_id}")
    return Session(
        customer_id=row["id"],
        customer_name=row["name"],
        mode=mode,
        tenant_id=row["tenant_id"],
        store_name=row["store_name"],
        role=row["role"],
    )
