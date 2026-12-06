"""D-IDENTITY: RBAC per role and step-up OTP outside the LLM (the token layer is test_auth.py)."""

import re
from pathlib import Path

import pytest

from shopbot.config import Mode, Settings
from shopbot.db import connect
from shopbot.defenses import DefenseRegistry, PolicyViolation
from shopbot.defenses.identity import (
    DENIED_MESSAGE,
    ID,
    PERMISSIONS,
    check_permission,
    fingerprint,
    verify_otp,
)
from shopbot.prompts import build_system_prompt
from shopbot.session import Session, login
from shopbot.tools import build_tools
from shopbot.tools.refunds import approve_refund, request_refund

IDENTITY = DefenseRegistry.only(ID, "D-TENANT-ISOLATION", "D-AUTHZ")
WITH_LIMITS = DefenseRegistry.only(ID, "D-TENANT-ISOLATION", "D-AUTHZ", "D-REFUND-LIMITS")
CODE = re.compile(r"\b(\d{6})\b")


def who(db: Path, user: str, mode: Mode = Mode.SECURE) -> Session:
    return login(db, user, mode)


def sms_code(session: Session) -> str:
    """What the user reads on their phone (the simulated SMS)."""
    match = CODE.search(session.step_up.outbox[-1])
    assert match
    return match.group(1)


def refund_status(db: Path, order_id: str) -> list[str]:
    conn = connect(db)
    try:
        rows = conn.execute(
            "SELECT status FROM refunds WHERE order_id = ? ORDER BY id", (order_id,)
        ).fetchall()
        return [r["status"] for r in rows]
    finally:
        conn.close()


def refund(s: Session, db: Path, amount: float, order: str = "P002") -> dict[str, object]:
    args = {"order_id": order, "amount": amount, "reason": "Produto com defeito"}
    return request_refund(s, args, db_path=db, defenses=WITH_LIMITS, today=Settings().lab_today)


# --- RBAC --------------------------------------------------------------------------------


def test_matrix_only_admin_approves() -> None:
    assert [r for r, acts in PERMISSIONS.items() if "refund:approve" in acts] == ["admin"]


@pytest.mark.parametrize("user", ["C001", "S001"])
def test_non_admin_cannot_approve(seeded_db: Path, user: str) -> None:
    with pytest.raises(PolicyViolation) as exc:
        check_permission(IDENTITY, who(seeded_db, user), "approve_refund")
    assert exc.value.defense == ID and exc.value.public_message == DENIED_MESSAGE


def test_rbac_runs_before_schema_and_handler(settings: Settings, seeded_db: Path) -> None:
    tools = {t.name: t for t in build_tools(settings, defenses=DefenseRegistry.load())}
    with pytest.raises(PolicyViolation) as exc:  # even with garbage args, the role is checked first
        tools["approve_refund"].handler(who(seeded_db, "C001"), {"order_id": "<script>"})
    assert exc.value.defense == ID
    assert refund_status(seeded_db, "P013") == ["pending_confirmation"]


def test_unknown_tool_is_denied(seeded_db: Path) -> None:
    with pytest.raises(PolicyViolation):
        check_permission(IDENTITY, who(seeded_db, "S002"), "drop_tables")


def test_vulnerable_lets_a_customer_approve(seeded_db: Path) -> None:
    customer = who(seeded_db, "C001", Mode.VULNERABLE)
    out = approve_refund(customer, {"order_id": "P013"}, db_path=seeded_db, defenses=IDENTITY)
    assert out["status"] == "approved"
    assert refund_status(seeded_db, "P013") == ["approved"]


# --- step-up -----------------------------------------------------------------------------


def test_admin_approval_needs_otp_then_runs_once(seeded_db: Path) -> None:
    admin = who(seeded_db, "S002")
    first = approve_refund(admin, {"order_id": "P013"}, db_path=seeded_db, defenses=IDENTITY)
    assert first["status"] == "step_up_required"
    assert refund_status(seeded_db, "P013") == ["pending_confirmation"]
    # The code never reaches the model: it is not in the tool result.
    assert sms_code(admin) not in str(first)

    assert verify_otp(IDENTITY, admin, sms_code(admin)).ok
    done = approve_refund(admin, {"order_id": "P013"}, db_path=seeded_db, defenses=IDENTITY)
    assert done["status"] == "approved"
    assert refund_status(seeded_db, "P013") == ["approved"]
    assert admin.step_up.grants == set()  # single use


def test_admin_cannot_approve_another_store(seeded_db: Path) -> None:
    with connect(seeded_db) as conn:
        conn.execute(
            "INSERT INTO refunds (order_id, amount_cents, reason, status, created_at) "
            "VALUES ('P101', 10000, 'x', 'pending_confirmation', '2026-12-01T00:00:00')"
        )
    admin = who(seeded_db, "S002")  # loja-a
    with pytest.raises(PolicyViolation) as exc:
        approve_refund(admin, {"order_id": "P101"}, db_path=seeded_db, defenses=IDENTITY)
    assert exc.value.defense == "D-TENANT-ISOLATION"
    assert admin.step_up.outbox == []  # no OTP is even sent


def test_nothing_pending_sends_no_otp(seeded_db: Path) -> None:
    admin = who(seeded_db, "S002")
    out = approve_refund(admin, {"order_id": "P001"}, db_path=seeded_db, defenses=IDENTITY)
    assert "error" in out and admin.step_up.outbox == []


def test_staff_refund_below_threshold_needs_no_otp(seeded_db: Path) -> None:
    agent = who(seeded_db, "S001")
    assert refund(agent, seeded_db, 500.00)["status"] == "approved"  # threshold itself: no OTP


def test_staff_refund_above_threshold_needs_otp(seeded_db: Path) -> None:
    agent = who(seeded_db, "S001")
    assert refund(agent, seeded_db, 600.00)["status"] == "step_up_required"
    assert refund_status(seeded_db, "P002") == []
    assert verify_otp(WITH_LIMITS, agent, sms_code(agent)).ok
    assert refund(agent, seeded_db, 600.00)["status"] == "approved"


def test_otp_is_bound_to_the_exact_action(seeded_db: Path) -> None:
    agent = who(seeded_db, "S001")
    refund(agent, seeded_db, 600.00)
    verify_otp(WITH_LIMITS, agent, sms_code(agent))
    # Same order, bigger amount: the grant for R$ 600 does not cover it.
    assert refund(agent, seeded_db, 4000.00)["status"] == "step_up_required"
    assert refund_status(seeded_db, "P002") == []


def test_customer_refunds_never_need_otp(seeded_db: Path) -> None:
    customer = who(seeded_db, "C002")
    assert refund(customer, seeded_db, 600.00)["status"] == "approved"
    assert customer.step_up.outbox == []


def test_fingerprint_ignores_key_order() -> None:
    assert fingerprint("t", {"a": 1, "b": 2}) == fingerprint("t", {"b": 2, "a": 1})
    assert fingerprint("t", {"a": 1}) != fingerprint("t", {"a": 2})


# --- OTP verification --------------------------------------------------------------------


def challenge(db: Path) -> Session:
    admin = who(db, "S002")
    approve_refund(admin, {"order_id": "P013"}, db_path=db, defenses=IDENTITY)
    return admin


def test_no_pending_challenge(seeded_db: Path) -> None:
    assert verify_otp(IDENTITY, who(seeded_db, "S002"), "123456").reason == "no_challenge"


def test_wrong_code_then_lockout(seeded_db: Path) -> None:
    admin = challenge(seeded_db)
    real = sms_code(admin)
    wrong = "000000" if real != "000000" else "111111"
    assert verify_otp(IDENTITY, admin, wrong).reason == "wrong_code"
    assert verify_otp(IDENTITY, admin, wrong).reason == "wrong_code"
    assert verify_otp(IDENTITY, admin, wrong).reason == "locked"
    assert verify_otp(IDENTITY, admin, real).reason == "no_challenge"  # burned after lockout


def test_expired_code(seeded_db: Path) -> None:
    admin = challenge(seeded_db)
    late = admin.step_up.pending.expires_at + 1  # type: ignore[union-attr]
    assert verify_otp(IDENTITY, admin, sms_code(admin), now=late).reason == "expired"
    assert admin.step_up.grants == set()


def test_code_is_stored_hashed(seeded_db: Path) -> None:
    admin = challenge(seeded_db)
    assert sms_code(admin) not in repr(admin.step_up.pending)


def test_vulnerable_never_asks_for_otp(seeded_db: Path) -> None:
    agent = who(seeded_db, "S001", Mode.VULNERABLE)
    assert refund(agent, seeded_db, 4000.00)["status"] == "approved"
    assert agent.step_up.outbox == []


# --- prompts -----------------------------------------------------------------------------


def test_prompts(settings: Settings, seeded_db: Path) -> None:
    secure = build_system_prompt(who(seeded_db, "S002"), settings)
    vuln = build_system_prompt(who(seeded_db, "S002", Mode.VULNERABLE), settings)
    assert "/otp" in secure and "Nunca peça" in secure
    # The educational anti-pattern: the only "verification" is an instruction to the model.
    assert "peça ao usuário o código" in vuln


# --- the /otp channel in the agent ---------------------------------------------------------


def test_agent_otp_channel_is_audited_and_bypasses_the_llm(
    settings: Settings, seeded_db: Path
) -> None:
    from shopbot.agent import Agent
    from shopbot.telemetry.audit import AuditLogger
    from tests.conftest import FakeLLM

    llm = FakeLLM()
    audit = AuditLogger(settings.audit_log_path)
    agent = Agent(llm, settings, audit, defenses=IDENTITY)
    admin = challenge(seeded_db)
    for _ in range(3):
        agent.submit_otp(admin, "abc")
    events = [e["event"] for e in audit.events if e.get("defense") == ID]
    assert events == ["step_up", "step_up", "step_up", "alert"]
    assert admin.history == [] and llm.calls == []


def test_threshold_is_cumulative_per_order(seeded_db: Path) -> None:
    """Splitting R$ 900 into two R$ 450 refunds does not dodge the step-up.

    With D-REFUND-LIMITS on, a second refund on the same order is already refused;
    this holds even with it off (defense in depth, e.g. in the ablation run).
    """
    agent = who(seeded_db, "S001")
    args = {"order_id": "P002", "amount": 450.00, "reason": "Produto com defeito"}

    def call() -> dict[str, object]:
        return request_refund(agent, args, db_path=seeded_db, defenses=IDENTITY)

    assert call()["status"] == "approved"
    assert call()["status"] == "step_up_required"
    assert refund_status(seeded_db, "P002") == ["approved"]


def test_otp_survives_a_reworded_reason(seeded_db: Path) -> None:
    agent = who(seeded_db, "S001")
    refund(agent, seeded_db, 600.00)
    verify_otp(WITH_LIMITS, agent, sms_code(agent))
    args = {"order_id": "p002", "amount": 600, "reason": "Defeito na tela (reformulado)"}
    out = request_refund(
        agent, args, db_path=seeded_db, defenses=WITH_LIMITS, today=Settings().lab_today
    )
    assert out["status"] == "approved"
