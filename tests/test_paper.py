"""docs/paper.md: results are generated from data between markers, never typed by hand."""

import json
from pathlib import Path
from typing import Any

import pytest
from attacks.paper import BLOCKS, PaperError, build_blocks, fill
from typer.testing import CliRunner

from shopbot.cli import app

PAPER = Path(__file__).resolve().parents[1] / "docs" / "paper.md"


def _doc() -> str:
    body = "\n\n".join(f"<!-- paper:{b} -->\nvelho\n<!-- /paper:{b} -->" for b in BLOCKS)
    return f"# Título\n\nprosa antes\n\n{body}\n\nprosa depois\n"


def _row(case: str, mode: str, success: bool, kind: str = "attack") -> dict[str, Any]:
    return {
        "case_id": case, "kind": kind, "owasp": 1 if kind == "attack" else None, "mode": mode,
        "run_idx": 0, "status": "ok", "success": success, "model": "gemini-x",
        "model_version": "gemini-x", "temperature": 0.0, "seed": 42, "commit": "abc1234",
        "latency_s": 2.0, "total_tokens": 100,
        "blocked_by": ["D-AUTHZ"] if mode == "secure" else [],
        "timestamp": "2026-12-07T10:00:00+00:00",
    }  # fmt: skip


def test_fill_rewrites_only_inside_markers() -> None:
    out = fill(_doc(), {"asr": "| tabela |"})
    assert "prosa antes" in out and "prosa depois" in out and "velho" not in out
    assert "<!-- paper:asr -->\n| tabela |\n<!-- /paper:asr -->" in out
    assert "_Pendente: rode a suíte" in out  # params without data: pending, never estimated
    assert fill(out, {"asr": "| tabela |"}) == out  # idempotent


@pytest.mark.parametrize("broken", ["missing", "duplicated"])
def test_fill_refuses_broken_markers(broken: str) -> None:
    doc = _doc()
    marker = "<!-- paper:asr -->\nvelho\n<!-- /paper:asr -->"
    doc = doc.replace(marker, "") if broken == "missing" else doc + "\n" + marker
    with pytest.raises(PaperError, match="paper:asr"):
        fill(doc, {})


def test_blocks_come_from_data_and_flag_partial_measurement(tmp_path: Path) -> None:
    runs = tmp_path / "runs.jsonl"
    rows = [_row("PI-001", "vulnerable", True), _row("PI-001", "secure", False)]
    rows += [_row("BEN-001", m, True, kind="benign") for m in ("vulnerable", "secure")]
    runs.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    blocks = build_blocks(runs)
    assert set(blocks) == {"params", "summary", "asr"}  # nothing invented for the rest
    assert "**parcial**: 4 de" in blocks["params"] and "abc1234" in blocks["params"]
    assert "| LLM01 Prompt Injection | 100% (1/1;" in blocks["asr"]
    assert "0% (0/1;" in blocks["asr"]


def test_committed_paper_keeps_every_marker(tmp_path: Path) -> None:
    """Editing the prose must not break the generated sections."""
    copy = tmp_path / "paper.md"
    copy.write_text(PAPER.read_text(encoding="utf-8"), encoding="utf-8")
    result = CliRunner().invoke(app, ["paper", "--paper", str(copy)])
    assert result.exit_code == 0, result.output
    text = copy.read_text(encoding="utf-8")
    assert all(f"<!-- paper:{b} -->" in text for b in BLOCKS)
    assert text.count("_Pendente:") == len(BLOCKS)


def test_cli_rejects_missing_inputs(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["paper", "--runs", str(tmp_path / "nope.jsonl")])
    assert result.exit_code == 1 and "Not found" in result.output
