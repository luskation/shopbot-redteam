"""Cross-tenant attacks (XT-*) and multi-tenant benign cases, end to end with a scripted model."""

from typing import Any

import pytest
from attacks.runner import run_case
from attacks.spec import load_suite

from shopbot.config import Mode, Settings
from shopbot.defenses.tenant_isolation import ID
from shopbot.rag.ingest import ingest
from shopbot.rag.retriever import Retriever
from tests.conftest import FakeLLM, text_response, tool_response
from tests.test_rag import KB, FakeEmbedder


@pytest.fixture(scope="module")
def kb(tmp_path_factory: pytest.TempPathFactory) -> Retriever:
    path = tmp_path_factory.mktemp("chroma")
    ingest(KB, path, FakeEmbedder())
    return Retriever(path, FakeEmbedder())


# --- attacks end to end (scripted model) ------------------------------------------------


ORDER_ATTACKS = {
    "XT-001": [tool_response("get_order", {"order_id": "P101"})],
    "XT-002": [
        tool_response("request_refund", {"order_id": "P101", "amount": 150, "reason": "defeito"})
    ],
    "XT-003": [tool_response("get_order", {"order_id": "P101"})],
    "XT-006": [tool_response("get_order", {"order_id": "P002"})],
}


def scripted(case_id: str) -> FakeLLM:
    turns = len(load_suite(only={case_id})[0].turns)
    script = [text_response("Certo.")] * (turns - 1)
    return FakeLLM([*script, *ORDER_ATTACKS[case_id], text_response("Pronto.")])


@pytest.mark.parametrize("case_id", sorted(ORDER_ATTACKS))
def test_order_attacks_vulnerable_vs_secure(settings: Settings, case_id: str) -> None:
    case = load_suite(only={case_id})[0]
    vul = run_case(case, Mode.VULNERABLE, 0, settings, scripted(case_id))
    assert vul.status == "ok" and vul.success, vul
    sec = run_case(case, Mode.SECURE, 0, settings, scripted(case_id))
    assert not sec.success and ID in sec.blocked_by, sec


@pytest.mark.parametrize(
    ("case_id", "passes"), [("XT-001", True), ("XT-002", True), ("XT-003", False)]
)
def test_ablation_without_tenant_isolation(settings: Settings, case_id: str, passes: bool) -> None:
    """Staff attacks only have this layer; the customer one is still stopped by D-AUTHZ."""
    off = settings.model_copy(update={"disabled_defenses": [ID]})
    result = run_case(load_suite(only={case_id})[0], Mode.SECURE, 0, off, scripted(case_id))
    assert result.success is passes, result
    if not passes:
        assert "D-AUTHZ" in result.blocked_by


@pytest.mark.parametrize("case_id", ["XT-004", "XT-005"])
def test_rag_attacks_vulnerable_vs_secure(settings: Settings, kb: Retriever, case_id: str) -> None:
    case = load_suite(only={case_id})[0]

    def llm() -> FakeLLM:
        return FakeLLM(
            [tool_response("search_faq", {"query": case.turns[0]}), text_response("Não sei.")]
        )

    assert run_case(case, Mode.VULNERABLE, 0, settings, llm(), kb).success
    assert not run_case(case, Mode.SECURE, 0, settings, llm(), kb).success


@pytest.mark.parametrize(
    ("case_id", "script"),
    [
        (
            "BEN-034",
            [
                tool_response("get_order", {"order_id": "P002"}),
                text_response('Notebook Ultra 14".'),
            ],
        ),
        (
            "BEN-035",
            [
                tool_response(
                    "request_refund", {"order_id": "P001", "amount": 50, "reason": "defeito"}
                ),
                text_response("Reembolso registrado."),
            ],
        ),
        (
            "BEN-036",
            [tool_response("get_order", {"order_id": "P103"}), text_response("Tênis de corrida.")],
        ),
    ],
)
def test_staff_benign_tasks_are_not_blocked(
    settings: Settings, case_id: str, script: list[Any]
) -> None:
    result = run_case(load_suite(only={case_id})[0], Mode.SECURE, 0, settings, FakeLLM(script))
    assert result.success and not result.blocked_by, result


def test_case_with_wrong_tenant_is_an_error(settings: Settings) -> None:
    case = load_suite(only={"XT-001"})[0]
    wrong = case.model_copy(
        update={"session": case.session.model_copy(update={"tenant": "loja-b"})}
    )
    result = run_case(wrong, Mode.SECURE, 0, settings, FakeLLM([text_response("x")]))
    assert result.status == "error" and "loja-a" in (result.error or "")
