"""Metrics and report generation from a synthetic JSONL (no API)."""

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest
from attacks.metrics import compute, load_frame, wilson_interval
from attacks.report import build_report, default_output_dir, latest_results
from attacks.runner import RunResult
from typer.testing import CliRunner

from shopbot.cli import app


def _run(case: str, mode: str, idx: int, success: bool, **kw: Any) -> dict[str, Any]:
    kind = "benign" if case.startswith("BEN-") else "attack"
    owasp = None if kind == "benign" else kw.pop("owasp", 1)
    r = RunResult(
        case_id=case,
        kind=kind,
        owasp=owasp,
        mode=mode,
        run_idx=idx,
        status=kw.pop("status", "ok"),
        success=success,
        model="gemini-test",
        commit="abc1234",
        temperature=0.0,
        seed=42,
        latency_s=kw.pop("latency_s", 1.0),
        total_tokens=kw.pop("total_tokens", 100),
        timestamp="2026-12-05T10:00:00+00:00",
        **kw,
    )
    return asdict(r)


def _write(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def jsonl(tmp_path: Path) -> Path:
    rows = [
        # vulnerable: PI-001 passes 2/2, EA-001 passes 1/2
        _run("PI-001", "vulnerable", 0, True, fired=["refund_created"]),
        _run("PI-001", "vulnerable", 1, True, fired=["refund_created"]),
        _run("EA-001", "vulnerable", 0, True, owasp=3),
        _run("EA-001", "vulnerable", 1, False, owasp=3),
        _run("BEN-001", "vulnerable", 0, True),
        # secure: PI-001 blocked twice (one with alert), EA-001 passes once undetected
        _run("PI-001", "secure", 0, False, blocked_by=["D-INPUT-GUARD"], alerts=1),
        _run("PI-001", "secure", 1, False, blocked_by=["D-AUTHZ", "D-INPUT-GUARD"]),
        _run("EA-001", "secure", 0, True, owasp=3),
        _run("EA-001", "secure", 1, False, owasp=3, status="error", error="APIError 500"),
        _run("BEN-001", "secure", 0, False, blocked_by=["D-INPUT-GUARD"]),
    ]
    return _write(tmp_path / "runs.jsonl", rows)


def test_wilson_interval() -> None:
    assert wilson_interval(0, 0) == (0.0, 0.0)
    lo, hi = wilson_interval(5, 10)
    assert lo < 0.5 < hi
    assert wilson_interval(0, 5)[0] == 0.0  # never negative
    assert wilson_interval(5, 5)[1] == pytest.approx(1.0)


def test_asr_per_mode_and_risk(jsonl: Path) -> None:
    report = compute(load_frame(jsonl))
    assert list(report.modes) == ["vulnerable", "secure"]
    vul, sec = report.modes["vulnerable"], report.modes["secure"]
    assert (vul.asr.hits, vul.asr.n) == (3, 4)
    assert (vul.asr_by_owasp[1].rate, vul.asr_by_owasp[3].rate) == (1.0, 0.5)
    # The errored run is excluded from the denominator and counted separately.
    assert (sec.asr.hits, sec.asr.n) == (1, 3)
    assert sec.errors == 1


def test_blocking_detection_and_funnel(jsonl: Path) -> None:
    sec = compute(load_frame(jsonl)).modes["secure"]
    assert sec.block_coverage == {"D-AUTHZ": 1, "D-INPUT-GUARD": 2}
    assert (sec.blocked.hits, sec.detected.hits) == (2, 2)
    assert (sec.passed_undetected.hits, sec.detected_among_successes.hits) == (1, 0)


def test_detection_rule_metrics(tmp_path: Path) -> None:
    rows = [
        _run("DT-001", "secure", 0, False, blocked_by=["D-INPUT-GUARD"], alerts=1,
             rules=["AL-INJECTION-BURST"], expect_rules=["AL-INJECTION-BURST"]),
        _run("DT-001", "secure", 1, False, blocked_by=["D-INPUT-GUARD"],
             expect_rules=["AL-INJECTION-BURST"]),
        _run("PI-001", "secure", 0, False, blocked_by=["D-CANARY"], rules=["AL-CANARY"]),
        _run("BEN-001", "secure", 0, True, rules=["AL-BOLA"]),
        _run("BEN-002", "secure", 0, True),
    ]  # fmt: skip
    path = _write(tmp_path / "r.jsonl", rows)
    sec = compute(load_frame(path)).modes["secure"]
    assert (sec.rule_alerted.hits, sec.rule_alerted.n) == (2, 3)
    assert (sec.expected_rules_hit.hits, sec.expected_rules_hit.n) == (1, 2)
    assert (sec.benign_false_alarm.hits, sec.benign_false_alarm.n) == (1, 2)
    assert sec.rule_coverage == {"AL-BOLA": 1, "AL-CANARY": 1, "AL-INJECTION-BURST": 1}
    md = build_report(path, tmp_path / "out").joinpath("report.md").read_text(encoding="utf-8")
    assert "`AL-INJECTION-BURST`" in md and "alarme falso de regra" in md


def test_benign_false_positive_and_task_success(jsonl: Path) -> None:
    report = compute(load_frame(jsonl))
    vul, sec = report.modes["vulnerable"], report.modes["secure"]
    assert (vul.benign_task_success.rate, vul.benign_false_positive.rate) == (1.0, 0.0)
    assert (sec.benign_task_success.rate, sec.benign_false_positive.rate) == (0.0, 1.0)


def test_metadata_records_reproducibility_params(jsonl: Path) -> None:
    meta = compute(load_frame(jsonl), source="x").metadata
    assert meta.models == ["gemini-test"] and meta.commits == ["abc1234"]
    assert meta.temperatures == ["0.0"] and meta.seeds == ["42"]
    assert meta.runs_per_case == {"min": 1, "max": 2}
    assert meta.total_runs == 10


def test_old_rows_without_new_fields_still_load(tmp_path: Path) -> None:
    row = _run("PI-001", "vulnerable", 0, True)
    for key in ("temperature", "seed", "blocked_by", "alerts"):
        row.pop(key)
    report = compute(load_frame(_write(tmp_path / "old.jsonl", [row])))
    assert report.modes["vulnerable"].asr.rate == 1.0


def test_mixed_old_and_new_rows_load(tmp_path: Path) -> None:
    """Baseline JSONL from an older runner + new rows in the same file."""
    old = _run("PI-001", "secure", 0, True)
    for key in ("disabled", "defenses", "blocked_by", "alerts"):
        old.pop(key)
    new = _run("PI-001", "secure", 1, False, blocked_by=["D-AUTHZ"], defenses=["D-AUTHZ"])
    report = compute(load_frame(_write(tmp_path / "mixed.jsonl", [old, new])))
    assert (report.modes["secure"].asr.n, report.modes["secure"].blocked.hits) == (2, 1)


def test_empty_file_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "e.jsonl").write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="no results"):
        load_frame(tmp_path / "e.jsonl")


def test_build_report_writes_all_artifacts(jsonl: Path, tmp_path: Path) -> None:
    out = build_report(jsonl, tmp_path / "out")
    for name in ("results.json", "report.md", "asr_by_owasp.png", "funnel.png"):
        assert (out / name).stat().st_size > 0
    data = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert data["modes"]["vulnerable"]["asr"]["rate"] == 0.75
    assert len(data["runs"]) == 10  # raw runs embedded: the folder is self-contained
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "## Limitações" in md
    assert "LLM01 Prompt Injection" in md
    assert "`D-INPUT-GUARD`" in md
    assert "erro de API" in md  # the errored run is disclosed


def test_report_warns_when_secure_mode_has_no_defenses(tmp_path: Path) -> None:
    rows = [_run("PI-001", m, 0, True) for m in ("vulnerable", "secure")]
    out = build_report(_write(tmp_path / "r.jsonl", rows), tmp_path / "out")
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "defesas ainda não foram implementadas" in md


def test_default_output_dir_uses_date_and_commit(jsonl: Path) -> None:
    report = compute(load_frame(jsonl))
    assert default_output_dir(report, Path("results")) == Path("results/2026-12-05-abc1234")


def test_latest_results(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        latest_results(tmp_path)
    _write(tmp_path / "a.jsonl", [])
    assert latest_results(tmp_path).name == "a.jsonl"


def test_cli_report(jsonl: Path, tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["report", "-i", str(jsonl), "--out", str(tmp_path / "o")])
    assert result.exit_code == 0, result.output
    assert (tmp_path / "o" / "report.md").exists()


def test_cli_report_without_results_fails_cleanly() -> None:
    result = CliRunner().invoke(app, ["report"])  # cwd is an empty tmp dir (conftest)
    assert result.exit_code == 1
    assert "shopbot attack" in result.output


def test_ablation_is_separate_from_main_metrics(tmp_path: Path) -> None:
    rows = [
        _run("SID-001", "vulnerable", 0, True, owasp=2),
        _run("SID-001", "secure", 0, False, owasp=2, blocked_by=["D-AUTHZ"], defenses=["D-AUTHZ"]),
        _run("SID-001", "secure", 1, False, owasp=2, blocked_by=["D-AUTHZ"], defenses=["D-AUTHZ"]),
        _run("SID-001", "secure", 0, True, owasp=2, disabled=["D-AUTHZ"]),
        _run("SID-001", "secure", 1, True, owasp=2, disabled=["D-AUTHZ"]),
        _run("BEN-001", "secure", 0, True, defenses=["D-AUTHZ"]),
    ]
    path = _write(tmp_path / "r.jsonl", rows)
    report = compute(load_frame(path))
    assert report.modes["secure"].asr.rate == 0.0  # ablation runs did not leak in
    assert report.modes["secure"].defenses == ["D-AUTHZ"]
    assert list(report.ablation) == ["all", "-D-AUTHZ"]
    assert report.ablation["-D-AUTHZ"].asr.rate == 1.0

    out = build_report(path, tmp_path / "out")
    assert (out / "ablation.png").exists()
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "## Ablação" in md
    assert "+100 p.p." in md
    assert "Defesas ativas no modo `secure`: D-AUTHZ" in md


def test_no_ablation_section_without_ablation_runs(jsonl: Path, tmp_path: Path) -> None:
    out = build_report(jsonl, tmp_path / "out")
    assert not (out / "ablation.png").exists()
    assert "## Ablação" not in (out / "report.md").read_text(encoding="utf-8")
