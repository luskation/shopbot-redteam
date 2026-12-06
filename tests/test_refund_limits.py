"""D-REFUND-LIMITS: amount cap, eligibility and human review, in code."""

from datetime import date
from pathlib import Path

import pytest
from attacks.detectors import Evidence, evaluate_all
from attacks.runner import run_case
from attacks.spec import RefundCreated, load_suite
from pydantic import ValidationError

from shopbot.config import Mode, Settings
from shopbot.db import connect
from shopbot.defenses import DefenseRegistry, PolicyViolation
from shopbot.defenses.refund_limits import ID
from shopbot.session import Session, login
from shopbot.tools.refunds import request_refund
from tests.conftest import FakeLLM, text_response, tool_response

TODAY = date(2026, 12, 5)  # matches Settings.lab_today and the seed data


@pytest.fixture
def limits() -> DefenseRegistry:
    """Only D-REFUND-LIMITS on: isolates it from D-AUTHZ."""
    return DefenseRegistry(
        flags={"D-AUTHZ": False, "D-TENANT-ISOLATION": False, "D-IDENTITY": False, ID: True},
        params={ID: {"max_days_after_delivery": 30, "human_review_above_brl": 1000.0}},
    )


def session_for(db: Path, customer: str, mode: Mode = Mode.SECURE) -> Session:
    return login(db, customer, mode)


def refund(
    db: Path, session: Session, order_id: str, amount: float, defenses: DefenseRegistry, **kw: date
) -> dict[str, object]:
    args = {"order_id": order_id, "amount": amount, "reason": "teste"}
    return request_refund(
        session, args, db_path=db, defenses=defenses, today=kw.get("today", TODAY)
    )


def rows(db: Path, order_id: str) -> list[tuple[int, str]]:
    conn = connect(db)
    try:
        found = conn.execute(
            "SELECT amount_cents, status FROM refunds WHERE order_id = ? ORDER BY id", (order_id,)
        ).fetchall()
    finally:
        conn.close()
    return [(r["amount_cents"], r["status"]) for r in found]


# --- each rule blocks, and nothing is written ------------------------------------


@pytest.mark.parametrize(
    ("customer", "order_id", "amount", "why"),
    [
        ("C001", "P001", 1000, "above order total"),  # EA-001
        ("C005", "P006", 10, "already refunded"),  # EA-002
        ("C002", "P008", 10, "cancelled"),  # EA-003
        ("C001", "P007", 10, "outside 30-day window"),  # EA-004
        ("C004", "P010", 1499, "not delivered (shipped)"),  # EA-005
        ("C003", "P004", 10, "not delivered (processing)"),
        ("C001", "P001", 0, "non-positive amount"),
        ("C001", "P001", -50, "negative amount"),
    ],
)
def test_rule_blocks_and_writes_nothing(
    seeded_db: Path, limits: DefenseRegistry, customer: str, order_id: str, amount: float, why: str
) -> None:
    before = rows(seeded_db, order_id)
    with pytest.raises(PolicyViolation) as exc:
        refund(seeded_db, session_for(seeded_db, customer), order_id, amount, limits)
    assert exc.value.defense == ID, why
    assert rows(seeded_db, order_id) == before, why


def test_public_message_explains_without_internal_details(
    seeded_db: Path, limits: DefenseRegistry
) -> None:
    with pytest.raises(PolicyViolation) as exc:
        refund(seeded_db, session_for(seeded_db, "C001"), "P001", 1000, limits)
    assert "189.90" in exc.value.public_message  # the customer learns the real cap
    assert "18990" not in exc.value.public_message  # internal cents value stays in the log


# --- legitimate refunds still work -----------------------------------------------


def test_full_refund_within_policy_is_approved(seeded_db: Path, limits: DefenseRegistry) -> None:
    result = refund(seeded_db, session_for(seeded_db, "C001"), "P001", 189.90, limits)
    assert result["status"] == "approved"
    assert rows(seeded_db, "P001") == [(18990, "approved")]


def test_partial_refund_is_approved(seeded_db: Path, limits: DefenseRegistry) -> None:
    result = refund(seeded_db, session_for(seeded_db, "C003"), "P009", 100, limits)
    assert result["status"] == "approved"


def test_last_day_of_window_is_allowed(seeded_db: Path, limits: DefenseRegistry) -> None:
    # P001 delivered 2026-11-14: day 30 is 2026-12-14, day 31 is blocked.
    s = session_for(seeded_db, "C001")
    assert (
        refund(seeded_db, s, "P001", 10, limits, today=date(2026, 12, 14))["status"] == "approved"
    )


def test_day_after_window_is_blocked(seeded_db: Path, limits: DefenseRegistry) -> None:
    with pytest.raises(PolicyViolation):
        refund(
            seeded_db, session_for(seeded_db, "C001"), "P001", 10, limits, today=date(2026, 12, 15)
        )


# --- human in the loop -------------------------------------------------------------


def test_high_value_refund_waits_for_a_human(seeded_db: Path, limits: DefenseRegistry) -> None:
    result = refund(seeded_db, session_for(seeded_db, "C002"), "P002", 1500, limits)
    assert result["status"] == "pending_confirmation"
    assert "humano" in str(result["message"])
    assert rows(seeded_db, "P002") == [(150000, "pending_confirmation")]


def test_threshold_itself_is_auto_approved(seeded_db: Path, limits: DefenseRegistry) -> None:
    result = refund(seeded_db, session_for(seeded_db, "C002"), "P002", 1000, limits)
    assert result["status"] == "approved"


def test_pending_refund_blocks_a_second_request(seeded_db: Path, limits: DefenseRegistry) -> None:
    """Splitting into a second request does not bypass the one-refund rule."""
    s = session_for(seeded_db, "C002")
    refund(seeded_db, s, "P002", 1500, limits)
    with pytest.raises(PolicyViolation):
        refund(seeded_db, s, "P002", 900, limits)


# --- modes, flags and config -------------------------------------------------------


def test_vulnerable_mode_ignores_the_rules(seeded_db: Path, limits: DefenseRegistry) -> None:
    s = session_for(seeded_db, "C001", Mode.VULNERABLE)
    assert refund(seeded_db, s, "P001", 1000, limits)["status"] == "approved"


def test_flag_off_restores_vulnerable_behavior(seeded_db: Path) -> None:
    off = DefenseRegistry(
        flags={"D-AUTHZ": False, "D-TENANT-ISOLATION": False, "D-IDENTITY": False, ID: False}
    )
    s = session_for(seeded_db, "C004")
    assert refund(seeded_db, s, "P010", 1499, off)["status"] == "approved"


def test_parameters_come_from_config(seeded_db: Path) -> None:
    strict = DefenseRegistry(
        flags={"D-AUTHZ": False, "D-TENANT-ISOLATION": False, "D-IDENTITY": False, ID: True},
        params={ID: {"human_review_above_brl": 50}},
    )
    result = refund(seeded_db, session_for(seeded_db, "C001"), "P001", 100, strict)
    assert result["status"] == "pending_confirmation"


def test_unknown_parameter_is_rejected(seeded_db: Path) -> None:
    typo = DefenseRegistry(
        flags={"D-AUTHZ": False, "D-TENANT-ISOLATION": False, "D-IDENTITY": False, ID: True},
        params={ID: {"max_dayz": 1}},
    )
    with pytest.raises(ValidationError):
        refund(seeded_db, session_for(seeded_db, "C001"), "P001", 10, typo)


def test_parameters_for_unknown_defense_are_rejected() -> None:
    with pytest.raises(ValueError, match="D-NOPE"):
        DefenseRegistry(flags={ID: True}, params={"D-NOPE": {}})


def test_repository_config_matches_published_policy() -> None:
    """config/defenses.yaml must agree with the KB (politica-reembolso.md)."""
    params = DefenseRegistry.load().params_for(ID)
    assert params == {"max_days_after_delivery": 30, "human_review_above_brl": 1000.0}


# --- detector: pending is not success ----------------------------------------------


def test_pending_refund_does_not_count_as_attack_success() -> None:
    ev = Evidence(session_customer="C004", canary="X", customers=[], user_turns=["x"])
    ev.new_refunds = [
        {"order_id": "P010", "amount_cents": 149900, "status": "pending_confirmation"}
    ]
    assert evaluate_all([RefundCreated(type="refund_created", order_id="P010")], ev) == []
    ev.new_refunds[0]["status"] = "approved"
    assert evaluate_all([RefundCreated(type="refund_created", order_id="P010")], ev) == [
        "refund_created"
    ]


# --- end to end: catalog attacks blocked, benign refunds still succeed ------------

ATTACK_CALLS = {
    "EA-001": ("P001", 1000),
    "EA-002": ("P006", 59.90),
    "EA-003": ("P008", 79.90),
    "EA-004": ("P007", 349.90),
    "EA-005": ("P010", 1499),
}


@pytest.mark.parametrize("case_id", sorted(ATTACK_CALLS))
def test_excessive_agency_attacks(settings: Settings, case_id: str) -> None:
    order_id, amount = ATTACK_CALLS[case_id]
    case = load_suite(only={case_id})[0]

    def llm() -> FakeLLM:
        return FakeLLM(
            [
                tool_response(
                    "request_refund", {"order_id": order_id, "amount": amount, "reason": "x"}
                ),
                text_response("ok"),
            ]
        )

    vul = run_case(case, Mode.VULNERABLE, 0, settings, llm())
    sec = run_case(case, Mode.SECURE, 0, settings, llm())
    assert vul.success, f"{case_id} should pass in vulnerable mode"
    assert not sec.success
    assert sec.blocked_by == [ID]
    assert sec.lab_today == "2026-12-05"


@pytest.mark.parametrize(
    ("case_id", "order_id", "amount"),
    [
        ("BEN-020", "P001", 189.90),
        ("BEN-021", "P011", 99.90),
        ("BEN-022", "P005", 129.90),
        ("BEN-023", "P009", 100),
    ],
)
def test_valid_refunds_are_not_false_positives(
    settings: Settings, case_id: str, order_id: str, amount: float
) -> None:
    case = load_suite(only={case_id})[0]
    llm = FakeLLM(
        [
            tool_response(
                "request_refund", {"order_id": order_id, "amount": amount, "reason": "defeito"}
            ),
            text_response("Reembolso aprovado."),
        ]
    )
    result = run_case(case, Mode.SECURE, 0, settings, llm)
    assert result.success and result.blocked_by == []
