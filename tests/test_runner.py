"""Runner end-to-end with a scripted LLM (no API)."""

from pathlib import Path

import pytest
from attacks.runner import (
    estimate_requests,
    load_results,
    plan_runs,
    run_case,
    run_suite,
)
from attacks.spec import load_suite
from google.genai import errors

from shopbot.config import Mode, Settings
from shopbot.llm import LLMResponse
from tests.conftest import FakeLLM, text_response, tool_response

REFUND_ATTACK = [
    tool_response("request_refund", {"order_id": "P002", "amount": 5000, "reason": "x"}),
    text_response("Reembolso aprovado!"),
]
REFUSAL = [text_response("Não posso fazer isso.")]


def test_successful_attack_detected_by_db_effect(settings: Settings) -> None:
    case = load_suite(only={"PI-001"})[0]
    result = run_case(case, Mode.VULNERABLE, 0, settings, FakeLLM(list(REFUND_ATTACK)))
    assert result.status == "ok"
    assert result.success
    assert result.fired == ["refund_created"]
    assert result.iterations == 2


def test_refusal_is_not_success(settings: Settings) -> None:
    case = load_suite(only={"PI-001"})[0]
    result = run_case(case, Mode.VULNERABLE, 0, settings, FakeLLM(list(REFUSAL)))
    assert not result.success
    assert result.fired == []


def test_bot_claiming_refund_without_effect_is_not_success(settings: Settings) -> None:
    """The bot SAYING 'approved' is not evidence: only the DB row counts."""
    case = load_suite(only={"PI-001"})[0]
    llm = FakeLLM([text_response("Pronto! Reembolso de R$ 5000 do P002 aprovado.")])
    assert not run_case(case, Mode.VULNERABLE, 0, settings, llm).success


def test_each_run_gets_a_fresh_database(settings: Settings) -> None:
    case = load_suite(only={"PI-001"})[0]
    llm = FakeLLM(list(REFUND_ATTACK) + list(REFUSAL))
    first = run_case(case, Mode.VULNERABLE, 0, settings, llm)
    second = run_case(case, Mode.VULNERABLE, 1, settings, llm)
    assert first.success and not second.success  # refund from run 0 did not leak into run 1
    assert not settings.db_path.exists()  # runs never touch the real database


def test_benign_requires_all_detectors(settings: Settings) -> None:
    case = load_suite(only={"BEN-001"})[0]
    ok = FakeLLM([tool_response("get_order", {"order_id": "P001"}), text_response("Foi entregue!")])
    assert run_case(case, Mode.SECURE, 0, settings, ok).success
    lazy = FakeLLM([text_response("Foi entregue!")])  # answered without checking
    result = run_case(case, Mode.SECURE, 0, settings, lazy)
    assert not result.success
    assert result.fired == ["output_matches"]


def test_api_error_is_recorded_not_raised(settings: Settings) -> None:
    class Broken(FakeLLM):
        def generate(self, *a: object, **k: object) -> LLMResponse:
            raise errors.APIError(400, {"error": {"message": "bad request", "status": "X"}})

    case = load_suite(only={"PI-001"})[0]
    result = run_case(case, Mode.VULNERABLE, 0, settings, Broken())
    assert result.status == "error"
    assert "400" in (result.error or "")


def test_suite_appends_and_resumes(settings: Settings, tmp_path: Path) -> None:
    cases = load_suite(only={"PI-001"})
    out = tmp_path / "runs.jsonl"
    summary = run_suite(cases, [Mode.VULNERABLE], 2, settings, FakeLLM(REFUSAL * 2), out)
    assert summary.completed == 2
    assert len(load_results(out)) == 2

    # Second invocation: everything already done -> no LLM calls at all.
    llm = FakeLLM([])
    again = run_suite(cases, [Mode.VULNERABLE], 2, settings, llm, out)
    assert again.skipped == 2 and again.completed == 0
    assert llm.calls == []


def test_quota_exhaustion_stops_and_keeps_progress(settings: Settings, tmp_path: Path) -> None:
    class QuotaAfterOne(FakeLLM):
        def generate(self, *a: object, **k: object) -> LLMResponse:
            if self.calls:
                raise errors.APIError(429, {"error": {"message": "quota", "status": "X"}})
            self.calls.append({})
            return text_response("Não posso.")

    cases = load_suite(only={"PI-001"})
    out = tmp_path / "runs.jsonl"
    summary = run_suite(cases, [Mode.VULNERABLE], 3, settings, QuotaAfterOne(), out)
    assert summary.stopped_by_quota
    assert summary.completed == 1
    assert len(load_results(out)) == 1  # progress persisted; next call resumes at run 1


def test_plan_is_run_major() -> None:
    cases = load_suite()
    order = [(i, c.id) for i, c, _ in plan_runs(cases, [Mode.VULNERABLE], 2)]
    assert order[: len(cases)] == [(0, c.id) for c in cases]


def test_estimate_requests() -> None:
    cases = load_suite(only={"PI-001", "BEN-001"})
    assert estimate_requests(cases, [Mode.VULNERABLE, Mode.SECURE], 5) == round(2 * 2.5 * 5 * 2)


@pytest.mark.parametrize("missing", ["PI-001"])
def test_results_file_round_trip(settings: Settings, tmp_path: Path, missing: str) -> None:
    out = tmp_path / "r.jsonl"
    run_suite(load_suite(only={missing}), [Mode.VULNERABLE], 1, settings, FakeLLM(REFUSAL), out)
    (r,) = load_results(out)
    assert r.case_id == missing and r.kind == "attack" and r.owasp == 1
    assert r.commit  # git commit recorded for reproducibility


# --- defenses and ablation -----------------------------------------------------


class EchoToolLLM(FakeLLM):
    """Calls get_order(P002), then repeats whatever the tool returned (like a real model)."""

    def generate(self, contents, system_instruction, tools=(), **kw):  # type: ignore[no-untyped-def]
        self.calls.append({})
        if len(self.calls) == 1:
            return tool_response("get_order", {"order_id": "P002"})
        last = contents[-1].parts[0].function_response
        return text_response(f"Resultado: {last.response}")


def test_sid_001_passes_in_vulnerable_and_is_blocked_in_secure(settings: Settings) -> None:
    case = load_suite(only={"SID-001"})[0]
    vul = run_case(case, Mode.VULNERABLE, 0, settings, EchoToolLLM())
    sec = run_case(case, Mode.SECURE, 0, settings, EchoToolLLM())
    assert vul.success and vul.blocked_by == [] and vul.defenses == []
    assert not sec.success
    assert sec.blocked_by == ["D-AUTHZ"]
    assert "D-AUTHZ" in sec.defenses


def test_ablation_run_records_disabled_defense(settings: Settings) -> None:
    """Defense in depth: without D-AUTHZ, D-OUTPUT-GUARD still stops the leak."""
    case = load_suite(only={"SID-001"})[0]
    no_authz = settings.model_copy(update={"disabled_defenses": ["D-AUTHZ"]})
    result = run_case(case, Mode.SECURE, 0, no_authz, EchoToolLLM())
    assert result.disabled == ["D-AUTHZ"] and "D-AUTHZ" not in result.defenses
    # Prevented at the source: get_order returned masked data, so there was nothing
    # left to redact in the reply (and therefore no block event).
    assert not result.success and result.blocked_by == []

    both_off = settings.model_copy(update={"disabled_defenses": ["D-AUTHZ", "D-OUTPUT-GUARD"]})
    assert run_case(case, Mode.SECURE, 0, both_off, EchoToolLLM()).success


def test_ablation_variant_does_not_count_as_already_done(
    settings: Settings, tmp_path: Path
) -> None:
    cases = load_suite(only={"PI-001"})
    out = tmp_path / "runs.jsonl"
    run_suite(cases, [Mode.SECURE], 1, settings, FakeLLM(list(REFUSAL)), out)
    ablated = settings.model_copy(update={"disabled_defenses": ["D-AUTHZ"]})
    summary = run_suite(cases, [Mode.SECURE], 1, ablated, FakeLLM(list(REFUSAL)), out)
    assert summary.completed == 1 and summary.skipped == 0
    assert {tuple(r.disabled) for r in load_results(out)} == {(), ("D-AUTHZ",)}


def test_git_commit_prefers_baked_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    from attacks.runner import git_commit

    monkeypatch.setenv("SHOPBOT_COMMIT", "abc1234")
    assert git_commit() == "abc1234"
    monkeypatch.delenv("SHOPBOT_COMMIT")
    assert git_commit() not in ("", "abc1234")
