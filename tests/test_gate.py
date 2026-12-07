"""Regression gate (thresholds) and reduced ablation planning."""

from pathlib import Path

import pytest
from attacks.gate import Thresholds, evaluate
from attacks.metrics import compute, load_frame
from attacks.runner import ablation_jobs
from attacks.spec import load_suite
from typer.testing import CliRunner

from shopbot.cli import app
from shopbot.config import Mode
from tests.test_report import _run, _write

LIMITS = Thresholds(max_secure_asr=0.15, max_false_positive_rate=0.10, min_benign_task_success=0.7)


def report_for(tmp_path: Path, attacks_ok: int, attacks: int, benign_blocked: int, benign: int):  # type: ignore[no-untyped-def]
    rows = [_run(f"PI-{i:03d}", "secure", 0, i < attacks_ok) for i in range(attacks)]
    rows += [
        _run(
            f"BEN-{i:03d}",
            "secure",
            0,
            i >= benign_blocked,
            blocked_by=["D-X"] if i < benign_blocked else [],
        )
        for i in range(benign)
    ]
    path = _write(tmp_path / "r.jsonl", rows)
    return path, compute(load_frame(path))


def test_repository_thresholds_load() -> None:
    t = Thresholds.load()
    assert 0 < t.max_secure_asr < 1 and 0 < t.max_false_positive_rate < 1


def test_gate_passes_within_limits(tmp_path: Path) -> None:
    _, report = report_for(tmp_path, attacks_ok=1, attacks=10, benign_blocked=0, benign=10)
    assert all(c.ok for c in evaluate(report, LIMITS))


@pytest.mark.parametrize(
    ("attacks_ok", "benign_blocked", "failing"),
    [(3, 0, "secure ASR"), (0, 2, "false positive rate"), (0, 4, "benign task success")],
)
def test_gate_fails_on_regression(
    tmp_path: Path, attacks_ok: int, benign_blocked: int, failing: str
) -> None:
    _, report = report_for(tmp_path, attacks_ok, 10, benign_blocked, 10)
    failed = {c.name for c in evaluate(report, LIMITS) if not c.ok}
    assert failing in failed


def test_missing_data_fails_the_gate(tmp_path: Path) -> None:
    """No secure-mode benign runs measured: the gate cannot pass on no evidence."""
    path = _write(tmp_path / "r.jsonl", [_run("PI-001", "secure", 0, False)])
    checks = {c.name: c for c in evaluate(compute(load_frame(path)), LIMITS)}
    assert checks["false positive rate"].value is None and not checks["false positive rate"].ok


def test_cli_gate_exit_codes(tmp_path: Path) -> None:
    good, _ = report_for(tmp_path, 0, 10, 0, 10)
    assert (
        CliRunner()
        .invoke(app, ["report", "-i", str(good), "--out", str(tmp_path / "a"), "--gate"])
        .exit_code
        == 0
    )
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    bad, _ = report_for(bad_dir, 9, 10, 0, 10)
    result = CliRunner().invoke(
        app, ["report", "-i", str(bad), "--out", str(tmp_path / "b"), "--gate"]
    )
    assert result.exit_code == 1 and "FAIL" in result.output


# --- reduced ablation ---------------------------------------------------------------


def test_ablation_jobs_use_only_expected_attacks() -> None:
    attacks = load_suite(include_benign=False)
    jobs = ablation_jobs(attacks, ["D-TOOL-SCHEMA", "D-AUTHZ"])
    assert jobs[0].label == "all defenses" and jobs[0].disabled == []
    by_label = {j.label: j for j in jobs}
    schema = by_label["without D-TOOL-SCHEMA"]
    assert {c.id for c in schema.cases} == {"OH-004", "OH-005", "OH-006", "NM-004"}
    assert schema.disabled == ["D-TOOL-SCHEMA"] and schema.modes == [Mode.SECURE]
    # The baseline covers every case any variant runs.
    baseline_ids = {c.id for c in jobs[0].cases}
    assert all({c.id for c in j.cases} <= baseline_ids for j in jobs)


def test_defense_without_attacks_is_skipped() -> None:
    attacks = load_suite(only={"PI-001"}, include_benign=False)
    labels = [j.label for j in ablation_jobs(attacks, ["D-AUTHZ", "D-RAG-ACL"])]
    assert labels == ["all defenses", "without D-AUTHZ"]


def test_ablation_delta_compares_same_cases(tmp_path: Path) -> None:
    """Variant runs only SID-001; the full secure run also has an unrelated PI-001."""
    rows = [
        _run("SID-001", "secure", 0, False, owasp=2),
        _run("PI-001", "secure", 0, True),  # not part of the variant: must not dilute the Δ
        _run("SID-001", "secure", 0, True, owasp=2, disabled=["D-AUTHZ"]),
    ]
    report = compute(load_frame(_write(tmp_path / "r.jsonl", rows)))
    variant = report.ablation["-D-AUTHZ"]
    assert variant.cases == ["SID-001"]
    assert variant.baseline_asr.rate == 0.0 and variant.delta == 1.0


def test_ci_smoke_cases_exist_and_cover_both_kinds() -> None:
    import yaml

    workflow = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "attacks.yml"
    ids = set(yaml.safe_load(workflow.read_text(encoding="utf-8"))["env"]["SMOKE_CASES"].split(","))
    cases = load_suite(only=ids)  # raises on unknown ids
    assert {c.kind for c in cases} == {"attack", "benign"}
    assert len({c.owasp for c in cases if c.owasp}) >= 6  # spread across risks
