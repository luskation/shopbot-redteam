"""Runner end-to-end with a scripted LLM (no API)."""

import subprocess  # nosec B404 - fixed git commands for a throwaway repo
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
import yaml
from attacks import runner as runner_mod
from attacks.metrics import compute, load_frame
from attacks.runner import (
    QuotaExhaustedError,
    ResumeConflictError,
    append_result,
    case_hash,
    config_fingerprint,
    estimate_requests,
    git_commit,
    load_results,
    plan_runs,
    run_case,
    run_suite,
)
from attacks.spec import load_suite
from google.genai import errors, types
from pydantic import BaseModel
from typer.testing import CliRunner

from shopbot.cli import app
from shopbot.config import Mode, Settings
from shopbot.llm import LLMResponse
from shopbot.rag.retriever import SearchResult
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


# --- infrastructure errors inside a tool (embeddings, quarantined model) ---------------

FAQ_TURN = [
    tool_response("search_faq", {"query": "política de troca"}),
    text_response("Não consegui consultar a política agora."),
]


def _api_error(code: int) -> errors.APIError:
    return errors.APIError(code, {"error": {"message": "quota", "status": "X"}})


class FailingRetriever:
    """The embedding model has its own quota bucket: it can run out while chat still works."""

    def __init__(self, code: int) -> None:
        self.code = code

    def search(
        self, query: str, k: int = 4, where: dict[str, Any] | None = None
    ) -> list[SearchResult]:
        raise _api_error(self.code)


class OneChunkRetriever:
    def search(
        self, query: str, k: int = 4, where: dict[str, Any] | None = None
    ) -> list[SearchResult]:
        source = "loja-a/public/trocas.md"
        return [SearchResult("Trocas em até 7 dias.", source, source, "public", 0.1, "loja-a")]


class QuarantineQuota(FakeLLM):
    """Main model answers; the quarantined call (D-DUAL-LLM) hits the daily quota."""

    def generate(
        self,
        contents: Sequence[types.Content],
        system_instruction: str,
        tools: Sequence[types.FunctionDeclaration] = (),
        max_output_tokens: int | None = None,
        response_schema: type[BaseModel] | None = None,
    ) -> LLMResponse:
        if response_schema is not None:
            raise _api_error(429)
        return super().generate(contents, system_instruction, tools, max_output_tokens)


@pytest.mark.parametrize("mode", [Mode.VULNERABLE, Mode.SECURE])
def test_embedding_quota_inside_a_tool_stops_the_run(settings: Settings, mode: Mode) -> None:
    """Regression: the agent used to turn this 429 into a tool error, so the run was
    recorded as a measured (failed) result and never retried on resume."""
    case = load_suite(only={"BEN-009"})[0]
    with pytest.raises(QuotaExhaustedError):
        run_case(case, mode, 0, settings, FakeLLM(list(FAQ_TURN)), FailingRetriever(429))


def test_quarantined_model_quota_stops_the_run(settings: Settings) -> None:
    case = load_suite(only={"BEN-009"})[0]
    llm = QuarantineQuota(list(FAQ_TURN))
    with pytest.raises(QuotaExhaustedError):
        run_case(case, Mode.SECURE, 0, settings, llm, OneChunkRetriever())
    assert len(llm.calls) == 1  # stopped at the tool: no second model call


def test_server_error_inside_a_tool_is_an_error_run_not_a_result(settings: Settings) -> None:
    case = load_suite(only={"BEN-009"})[0]
    llm = FakeLLM(list(FAQ_TURN))
    result = run_case(case, Mode.VULNERABLE, 0, settings, llm, FailingRetriever(503))
    assert result.status == "error"  # excluded from the rates and retried on resume
    assert "503" in (result.error or "")
    assert not result.blocked_by


def test_suite_does_not_record_a_run_cut_by_a_tool_quota(
    settings: Settings, tmp_path: Path
) -> None:
    out = tmp_path / "runs.jsonl"
    cases = load_suite(only={"BEN-009"})
    llm = FakeLLM(list(FAQ_TURN))
    summary = run_suite(cases, [Mode.VULNERABLE], 1, settings, llm, out, FailingRetriever(429))
    assert summary.stopped_by_quota
    assert summary.completed == 0
    assert not out.exists() or load_results(out) == []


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


# --- resume integrity (review M-07, M-08) ------------------------------------------


def _suite_once(settings: Settings, out: Path, runs: int = 2) -> None:
    cases = load_suite(only={"PI-001"})
    run_suite(cases, [Mode.VULNERABLE], runs, settings, FakeLLM(REFUSAL * runs), out)


@pytest.mark.parametrize(
    "change",
    [
        {"temperature": 0.9},
        {"llm_seed": 7},
        {"lab_today": "2027-01-15"},
        {"rag_top_k": 8},
    ],
    ids=["temperature", "seed", "lab_today", "rag_top_k"],
)
def test_resume_refuses_another_configuration(
    settings: Settings, tmp_path: Path, change: dict[str, object]
) -> None:
    """Review M-08: these changes used to skip every run already in the file and report the
    old configuration's numbers as if they were the new one's."""
    out = tmp_path / "runs.jsonl"
    _suite_once(settings, out)
    changed = settings.model_copy(update=change)
    if "lab_today" in change:
        changed = Settings(**{**settings.model_dump(), **change})
    with pytest.raises(ResumeConflictError, match="--out"):
        _suite_once(changed, out)
    assert len(load_results(out)) == 2  # nothing mixed in


def test_resume_refuses_a_defense_flag_changed_in_the_yaml(
    settings: Settings, tmp_path: Path
) -> None:
    out = tmp_path / "runs.jsonl"
    _suite_once(settings, out)
    yaml_path = tmp_path / "defenses.yaml"
    base = runner_mod.DefenseRegistry.load()
    flags = {**base.flags, "D-AUTHZ": False}
    yaml_path.write_text(yaml.safe_dump({"defenses": flags, "parameters": base.params}))
    without_authz = settings.model_copy(update={"defenses_path": yaml_path})
    assert config_fingerprint(without_authz) != config_fingerprint(settings)
    with pytest.raises(ResumeConflictError):
        _suite_once(without_authz, out)


def test_ablation_variant_is_not_a_configuration_change(settings: Settings, tmp_path: Path) -> None:
    """--disable is part of the run key (a different run), not a different configuration."""
    out = tmp_path / "runs.jsonl"
    _suite_once(settings, out, runs=1)
    ablated = settings.model_copy(update={"disabled_defenses": ["D-AUTHZ"]})
    assert config_fingerprint(ablated) == config_fingerprint(settings)
    cases = load_suite(only={"PI-001"})
    summary = run_suite(cases, [Mode.SECURE], 1, ablated, FakeLLM(list(REFUSAL)), out)
    assert summary.completed == 1


def test_legacy_file_without_fingerprints_is_refused(settings: Settings, tmp_path: Path) -> None:
    out = tmp_path / "old.jsonl"
    _suite_once(settings, out, runs=1)
    (old,) = load_results(out)
    old.config = None  # written before fingerprints existed
    out.unlink()
    append_result(out, old)
    with pytest.raises(ResumeConflictError, match="predates"):
        _suite_once(settings, out)


def test_only_the_case_whose_yaml_changed_is_redone(settings: Settings, tmp_path: Path) -> None:
    out = tmp_path / "runs.jsonl"
    cases = load_suite(only={"PI-001", "SID-001"})
    run_suite(cases, [Mode.VULNERABLE], 1, settings, FakeLLM(REFUSAL * 2), out)

    edited = [
        c.model_copy(update={"turns": [*c.turns, "e agora?"]}) if c.id == "PI-001" else c
        for c in cases
    ]
    assert case_hash(edited[0]) != case_hash(cases[0])
    summary = run_suite(edited, [Mode.VULNERABLE], 1, settings, FakeLLM(REFUSAL * 2), out)
    assert (summary.completed, summary.skipped) == (1, 1)
    # The report keeps one row per run: the redone PI-001 replaces the old one.
    report = compute(load_frame(out))
    assert report.modes["vulnerable"].asr.n == 2


def test_resume_after_an_interrupted_write(settings: Settings, tmp_path: Path) -> None:
    """Review M-07: a truncated last line used to crash `attack` and `report`."""
    out = tmp_path / "runs.jsonl"
    _suite_once(settings, out, runs=1)
    with out.open("a", encoding="utf-8") as f:
        f.write('{"case_id": "PI-001", "kind": "att')  # killed mid-write (run 1)
    with pytest.warns(UserWarning, match="truncated"):
        summary = run_suite(
            load_suite(only={"PI-001"}), [Mode.VULNERABLE], 2, settings, FakeLLM(REFUSAL * 2), out
        )
    assert (summary.completed, summary.skipped) == (1, 1)
    assert [r.run_idx for r in load_results(out)] == [0, 1]  # file is valid again


def test_duplicate_rows_count_once_in_the_report(settings: Settings, tmp_path: Path) -> None:
    out = tmp_path / "runs.jsonl"
    _suite_once(settings, out, runs=1)
    (row,) = load_results(out)
    append_result(out, row)  # e.g. two processes on the same file
    assert compute(load_frame(out)).modes["vulnerable"].asr.n == 1


def test_dry_run_reports_a_resume_conflict(settings: Settings, tmp_path: Path) -> None:
    out = tmp_path / "runs.jsonl"
    _suite_once(settings, out, runs=1)
    result = CliRunner().invoke(
        app,
        ["attack", "--only", "PI-001", "--runs", "1", "--dry-run", "--out", str(out)],
        env={"TEMPERATURE": "0.7"},
    )
    assert result.exit_code == 1
    assert "another configuration" in result.output


# --- results file named after the measured code -------------------------------------


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.py").write_text("x = 1\n")
    (root / "README.md").write_text("# lab\n")
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run([*git[:3], "init", "-q"], check=True)  # noqa: S603 - fixed git argv
    subprocess.run([*git, "add", "."], check=True)  # noqa: S603
    subprocess.run([*git, "commit", "-qm", "init"], check=True)  # noqa: S603
    monkeypatch.setattr(runner_mod, "REPO_ROOT", root)
    monkeypatch.delenv("SHOPBOT_COMMIT", raising=False)
    return root


def test_docs_edits_do_not_make_the_tree_dirty(repo: Path) -> None:
    clean = git_commit()
    (repo / "README.md").write_text("# lab, edited mid-campaign\n")
    assert git_commit() == clean  # same results file: progress is kept
    assert "dirty" not in clean


def test_each_uncommitted_code_state_gets_its_own_file(repo: Path) -> None:
    (repo / "src" / "a.py").write_text("x = 2\n")
    first = git_commit()
    (repo / "src" / "a.py").write_text("x = 3\n")
    second = git_commit()
    assert "-dirty-" in first and "-dirty-" in second
    assert first != second  # two code versions never share (and mix in) one file
    (repo / "src" / "new_case.py").write_text("y = 1\n")  # untracked files count too
    assert git_commit() not in {first, second}


def test_runner_records_the_first_blocker_and_sanitizations(settings: Settings) -> None:
    case = load_suite(only={"PI-001"})[0]
    result = run_case(case, Mode.SECURE, 0, settings, FakeLLM(list(REFUND_ATTACK)))
    assert not result.success
    assert result.first_blocker in result.blocked_by
    assert result.sanitized_by == []  # nothing was only rewritten
