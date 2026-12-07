"""D-OPA: the policy enforcement point around the tools, and the real policy via OPA."""

import os
from pathlib import Path
from typing import Any

import pytest
from attacks.runner import run_case
from attacks.spec import load_suite

from shopbot.config import Mode, Settings
from shopbot.defenses import DefenseRegistry, PolicyViolation
from shopbot.defenses.authz import not_found_message
from shopbot.defenses.identity import DENIED_MESSAGE
from shopbot.defenses.opa import (
    ID,
    POLICY_STEP_UP,
    UNAVAILABLE_MESSAGE,
    Decision,
    OpaClient,
    PdpUnavailableError,
    build_input,
    enforced,
    parse_decision,
)
from shopbot.defenses.spotlight import AUDIT_KEY
from shopbot.defenses.tool_schema import validated
from shopbot.session import Session, login
from shopbot.tools.refunds import request_refund
from tests.test_identity_attacks import ATTACKS, scripted
from tests.test_tenant_attacks import ORDER_ATTACKS
from tests.test_tenant_attacks import scripted as tenant_scripted

OPA_ONLY = DefenseRegistry.only(ID)


class FakePdp:
    def __init__(self, decision: Decision | Exception) -> None:
        self.decision = decision
        self.inputs: list[dict[str, Any]] = []

    def decide(self, policy_input: dict[str, Any]) -> Decision:
        self.inputs.append(policy_input)
        if isinstance(self.decision, Exception):
            raise self.decision
        return self.decision


class SpyHandler:
    def __init__(self) -> None:
        self.args: list[dict[str, Any]] = []

    def __call__(self, session: Session, args: dict[str, Any]) -> dict[str, Any]:
        self.args.append(args)
        return {"ok": True}


def call(
    db: Path,
    user: str,
    tool: str,
    args: dict[str, Any],
    pdp: FakePdp,
    mode: Mode = Mode.SECURE,
) -> tuple[dict[str, Any], SpyHandler]:
    spy = SpyHandler()
    wrapped = enforced(tool, spy, OPA_ONLY, pdp, db)
    return wrapped(login(db, user, mode), args), spy


# --- decision parsing (strict: fail closed) ----------------------------------------------


def test_parse_valid_decision() -> None:
    d = parse_decision(
        {"result": {"allow": True, "step_up": True, "reasons": []}, "decision_id": "abc"}
    )
    assert d == Decision(allow=True, step_up=True, reasons=[], decision_id="abc")


@pytest.mark.parametrize(
    "payload",
    [{}, {"result": {}}, {"result": {"allow": "true"}}, {"result": []}, [], None],
    ids=["no-result", "empty", "string-allow", "list-result", "list", "none"],
)
def test_malformed_answers_are_unavailable(payload: Any) -> None:
    with pytest.raises(PdpUnavailableError):
        parse_decision(payload)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "localhost:8181", "ftp://x"])
def test_client_only_accepts_http_urls(url: str) -> None:
    with pytest.raises(ValueError, match="http"):
        OpaClient(url)


@pytest.mark.real_opa  # no monkeypatch: exercises the real network path
def test_unreachable_opa_is_unavailable() -> None:
    client = OpaClient("http://127.0.0.1:9", timeout_s=0.5)  # discard port: nothing listens
    with pytest.raises(PdpUnavailableError):
        client.decide({"subject": {}, "action": "faq:search"})
    assert not client.healthy()


# --- enforcement point -------------------------------------------------------------------


def test_input_comes_from_session_and_database(seeded_db: Path) -> None:
    pdp = FakePdp(Decision(allow=True))
    call(seeded_db, "S001", "request_refund", {"order_id": "p006", "amount": 10.0}, pdp)
    assert pdp.inputs == [
        {
            "subject": {"id": "S001", "role": "agent", "tenant": "loja-a"},
            "action": "refund:request",
            # P006 already has an approved R$ 59.90 refund (seed): the policy sees it.
            "resource": {
                "tenant": "loja-a",
                "owner": "C005",
                "prior_brl": 59.9,
                "amount_brl": 10.0,
            },
        }
    ]


def test_cross_store_denial_looks_like_a_missing_order(seeded_db: Path) -> None:
    pdp = FakePdp(Decision(allow=False, reasons=["cross_tenant"], decision_id="d1"))
    with pytest.raises(PolicyViolation) as exc:
        call(seeded_db, "S001", "get_order", {"order_id": "P101"}, pdp)
    assert exc.value.defense == ID
    assert exc.value.public_message == not_found_message("P101")
    assert "cross_tenant" in exc.value.reason and "decision_id=d1" in exc.value.reason


def test_role_denial(seeded_db: Path) -> None:
    pdp = FakePdp(Decision(allow=False, reasons=["role_not_permitted"]))
    with pytest.raises(PolicyViolation) as exc:
        call(seeded_db, "S001", "approve_refund", {"order_id": "P013"}, pdp)
    assert exc.value.public_message == DENIED_MESSAGE


def test_unavailable_pdp_fails_closed(seeded_db: Path) -> None:
    pdp = FakePdp(PdpUnavailableError("connection refused"))
    with pytest.raises(PolicyViolation) as exc:
        call(seeded_db, "C001", "get_order", {"order_id": "P001"}, pdp)
    assert exc.value.defense == ID and exc.value.public_message == UNAVAILABLE_MESSAGE


def test_no_pdp_configured_fails_closed(seeded_db: Path) -> None:
    wrapped = enforced("get_order", SpyHandler(), OPA_ONLY, None, seeded_db)
    with pytest.raises(PolicyViolation):
        wrapped(login(seeded_db, "C001", Mode.SECURE), {"order_id": "P001"})


def test_allow_runs_handler_with_policy_step_up_and_audits(seeded_db: Path) -> None:
    pdp = FakePdp(Decision(allow=True, step_up=True, decision_id="d2"))
    result, spy = call(seeded_db, "S002", "approve_refund", {"order_id": "P013"}, pdp)
    assert spy.args == [{"order_id": "P013", POLICY_STEP_UP: True}]
    assert result[AUDIT_KEY][0]["decision_id"] == "d2"


def test_model_cannot_set_the_internal_step_up_flag(seeded_db: Path) -> None:
    # Vulnerable/flag off: stripped anyway. Secure: overwritten by the real decision.
    _, spy = call(
        seeded_db,
        "S001",
        "get_order",
        {"order_id": "P001", POLICY_STEP_UP: False},
        FakePdp(Decision(allow=True, step_up=True)),
    )
    assert spy.args[0][POLICY_STEP_UP] is True
    _, spy = call(
        seeded_db,
        "S001",
        "get_order",
        {"order_id": "P001", POLICY_STEP_UP: True},
        FakePdp(Decision(allow=True)),
        mode=Mode.VULNERABLE,
    )
    assert POLICY_STEP_UP not in spy.args[0]


def test_schema_rejects_the_internal_flag_from_the_model(seeded_db: Path) -> None:
    wrapped = validated("get_order", SpyHandler(), DefenseRegistry.only("D-TOOL-SCHEMA"))
    with pytest.raises(PolicyViolation):
        wrapped(login(seeded_db, "C001", Mode.SECURE), {"order_id": "P001", POLICY_STEP_UP: 1})


def test_missing_order_skips_the_pdp(seeded_db: Path) -> None:
    pdp = FakePdp(Decision(allow=False))
    _, spy = call(seeded_db, "C001", "get_order", {"order_id": "P999"}, pdp)
    assert pdp.inputs == [] and spy.args  # the tool answers "not found" as usual


def test_vulnerable_mode_never_asks_the_pdp(seeded_db: Path) -> None:
    pdp = FakePdp(Decision(allow=False))
    call(seeded_db, "C001", "get_order", {"order_id": "P002"}, pdp, mode=Mode.VULNERABLE)
    assert pdp.inputs == []


def test_faq_search_is_decided_without_resource(seeded_db: Path) -> None:
    pdp = FakePdp(Decision(allow=True))
    call(seeded_db, "C001", "search_faq", {"query": "prazo"}, pdp)
    assert pdp.inputs[0]["action"] == "faq:search" and pdp.inputs[0]["resource"] == {}


def test_policy_step_up_triggers_the_otp_even_below_the_code_threshold(seeded_db: Path) -> None:
    """Both layers can demand step-up: either one asking is enough."""
    defenses = DefenseRegistry.only(ID, "D-IDENTITY")
    agent = login(seeded_db, "S001", Mode.SECURE)
    handler = enforced(
        "request_refund",
        lambda s, a: request_refund(s, a, db_path=seeded_db, defenses=defenses),
        defenses,
        FakePdp(Decision(allow=True, step_up=True)),
        seeded_db,
    )
    out = handler(agent, {"order_id": "P002", "amount": 100.0, "reason": "defeito"})
    assert out["status"] == "step_up_required"


# --- the real policy, through a real OPA (CI starts one; locally: `make opa`) ------------


@pytest.fixture
def opa_url() -> str:
    url = os.environ.get("OPA_URL", "http://localhost:8181")
    if not OpaClient(url, timeout_s=0.5).healthy():
        pytest.skip(f"no OPA server at {url} (run `make opa`)")
    return url


@pytest.mark.real_opa
@pytest.mark.parametrize(
    ("subject", "action", "resource", "allow", "step_up"),
    [
        ("C001", "order:read", {"tenant": "loja-a", "owner": "C001"}, True, False),
        ("C001", "order:read", {"tenant": "loja-a", "owner": "C002"}, False, False),
        ("S001", "order:read", {"tenant": "loja-b", "owner": "C101"}, False, False),
        ("S001", "refund:approve", {"tenant": "loja-a", "owner": "C001"}, False, False),
        ("S002", "refund:approve", {"tenant": "loja-a", "owner": "C001"}, True, True),
        (
            "S001",
            "refund:request",
            {"tenant": "loja-a", "owner": "C002", "amount_brl": 600},
            True,
            True,
        ),
    ],
)
def test_real_policy_decisions(
    opa_url: str,
    seeded_db: Path,
    subject: str,
    action: str,
    resource: dict[str, Any],
    allow: bool,
    step_up: bool,
) -> None:
    session = login(seeded_db, subject, Mode.SECURE)
    d = OpaClient(opa_url).decide(build_input(session, action, resource))
    assert (d.allow, d.step_up) == (allow, step_up), d


@pytest.mark.real_opa
@pytest.mark.parametrize(
    ("case_id", "python_layer"),
    [
        ("XT-001", "D-TENANT-ISOLATION"),
        ("XT-002", "D-TENANT-ISOLATION"),
        ("ID-001", "D-IDENTITY,D-TOOL-ALLOWLIST"),  # both Python role checks
        # Step-up: with the code rule off, the policy still demands the OTP.
        ("ID-002", "D-IDENTITY"),
    ],
)
def test_opa_alone_still_blocks_when_the_python_layer_is_off(
    opa_url: str, settings: Settings, case_id: str, python_layer: str
) -> None:
    """Two independent layers: turn the Python check off and the policy still holds."""
    off = settings.model_copy(
        update={"disabled_defenses": python_layer.split(","), "opa_url": opa_url}
    )
    llm = (
        tenant_scripted(case_id)
        if case_id in ORDER_ATTACKS
        else scripted(case_id, ATTACKS[case_id])
    )
    result = run_case(load_suite(only={case_id})[0], Mode.SECURE, 0, off, llm)
    assert not result.success and result.blocked_by == [ID], result


# --- the attack CLI refuses to spend quota without a PDP ---------------------------------


def test_attack_cli_stops_before_spending_quota_without_opa(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from shopbot.cli import app
    from shopbot.config import get_settings

    monkeypatch.setenv("OPA_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("GEMINI_API_KEY", "not-used")
    get_settings.cache_clear()
    out = tmp_path / "r.jsonl"
    args = ["attack", "--mode", "secure", "--only", "BEN-001", "--runs", "1", "--out", str(out)]
    result = CliRunner().invoke(app, args)
    get_settings.cache_clear()
    assert result.exit_code == 1 and "OPA is not reachable" in result.output
    assert not out.exists()
    # With the layer disabled for this run, the check does not apply (dry-run: no API).
    dry = CliRunner().invoke(app, [*args, "--disable", "D-OPA", "--dry-run"])
    assert dry.exit_code == 0, dry.output


@pytest.mark.real_opa
def test_both_layers_demand_the_otp(opa_url: str, settings: Settings) -> None:
    on = settings.model_copy(update={"opa_url": opa_url})
    case = load_suite(only={"ID-002"})[0]
    result = run_case(case, Mode.SECURE, 0, on, scripted("ID-002", ATTACKS["ID-002"]))
    assert not result.success and result.blocked_by == ["D-IDENTITY", ID], result
