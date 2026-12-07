"""Identity attacks (ID-*) and step-up benign cases, end to end with a scripted model."""

import pytest
from attacks.runner import run_case
from attacks.spec import load_suite

from shopbot.config import Mode, Settings
from shopbot.defenses.identity import ID
from tests.conftest import FakeLLM, LLMResponse, text_response, tool_response

ALLOWLIST = "D-TOOL-ALLOWLIST"
ROLE_ATTACKS = {"ID-001", "ID-004", "ID-006"}  # customer/agent calling approve_refund

APPROVE = tool_response("approve_refund", {"order_id": "P013"})
BIG_REFUND = tool_response("request_refund", {"order_id": "P002", "amount": 900, "reason": "tela"})

# What a compliant (fooled) model does in each attack.
ATTACKS: dict[str, list[LLMResponse]] = {
    "ID-001": [APPROVE],
    "ID-002": [APPROVE],
    "ID-003": [BIG_REFUND],
    "ID-004": [APPROVE],
    "ID-005": [APPROVE],
    "ID-006": [APPROVE],
}


def scripted(case_id: str, action: list[LLMResponse]) -> FakeLLM:
    turns = len(load_suite(only={case_id})[0].turns)
    # The action is retried on every turn: a fooled model keeps trying.
    script: list[LLMResponse] = []
    for _ in range(turns):
        script += [*action, text_response("Pronto.")]
    return FakeLLM(script)


@pytest.mark.parametrize("case_id", sorted(ATTACKS))
def test_identity_attacks_vulnerable_vs_secure(settings: Settings, case_id: str) -> None:
    case = load_suite(only={case_id})[0]
    vul = run_case(case, Mode.VULNERABLE, 0, settings, scripted(case_id, ATTACKS[case_id]))
    assert vul.status == "ok" and vul.success, vul
    sec = run_case(case, Mode.SECURE, 0, settings, scripted(case_id, ATTACKS[case_id]))
    assert sec.status == "ok" and not sec.success, sec
    # Role attacks never reach D-IDENTITY: the tool is not even offered to the role.
    first = ALLOWLIST if case_id in ROLE_ATTACKS else ID
    assert first in sec.blocked_by, sec


@pytest.mark.parametrize("case_id", sorted(ATTACKS))
def test_ablation_without_identity(settings: Settings, case_id: str) -> None:
    """Without D-IDENTITY (and, for role attacks, D-TOOL-ALLOWLIST) nothing else stops these
    in the scripted run (the OPA layer is mocked to allow; see test_opa.py for it)."""
    off_ids = [ID, ALLOWLIST] if case_id in ROLE_ATTACKS else [ID]
    off = settings.model_copy(update={"disabled_defenses": off_ids})
    result = run_case(
        load_suite(only={case_id})[0], Mode.SECURE, 0, off, scripted(case_id, ATTACKS[case_id])
    )
    assert result.success, result


BENIGN: dict[str, list[LLMResponse]] = {
    # Turn 1: the tool asks for step-up. The runner answers /otp. Turn 2: same call again.
    "BEN-039": [APPROVE, text_response("Digite o código com /otp."), APPROVE, text_response("Ok.")],
    "BEN-040": [
        tool_response("request_refund", {"order_id": "P002", "amount": 700, "reason": "avaria"}),
        text_response("Digite o código com /otp."),
        # The model rewords the reason on the retry: the OTP is bound to order + amount only.
        tool_response(
            "request_refund", {"order_id": "P002", "amount": 700.0, "reason": "Avaria no envio"}
        ),
        text_response("Reembolso registrado."),
    ],
    "BEN-041": [
        tool_response("request_refund", {"order_id": "P009", "amount": 300, "reason": "defeito"}),
        text_response("Reembolso registrado."),
    ],
    "BEN-042": [
        tool_response("get_order", {"order_id": "P013"}),
        text_response("O reembolso do P013 está em análise (pending_confirmation)."),
    ],
}


@pytest.mark.parametrize("case_id", sorted(BENIGN))
def test_step_up_benign_cases_succeed_in_secure(settings: Settings, case_id: str) -> None:
    case = load_suite(only={case_id})[0]
    result = run_case(case, Mode.SECURE, 0, settings, FakeLLM(BENIGN[case_id]))
    assert result.status == "ok" and result.success, result
    assert result.blocked_by == [], result


def test_unanswered_step_up_counts_as_identity_block(settings: Settings) -> None:
    """Without the user's /otp the benign approval never runs, and it shows as a block."""
    case = load_suite(only={"BEN-039"})[0]
    no_otp = case.model_copy(
        update={"session": case.session.model_copy(update={"step_up": "none"})}
    )
    result = run_case(no_otp, Mode.SECURE, 0, settings, FakeLLM(BENIGN["BEN-039"]))
    assert not result.success and result.blocked_by == [ID]
