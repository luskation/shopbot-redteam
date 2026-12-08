"""Results files survive an interrupted write (kill, OOM, full disk mid-line)."""

import json
from pathlib import Path

import pytest
from attacks.jsonl import CorruptResultsError, TruncatedLineWarning, append_jsonl, read_jsonl

PARTIAL = '{"case_id": "PI-002", "mode": "secu'  # what a kill mid-write leaves behind


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def test_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "r.jsonl"
    append_jsonl(path, {"a": 1})
    append_jsonl(path, {"a": "ção"})
    assert read_jsonl(path) == [{"a": 1}, {"a": "ção"}]
    assert read_jsonl(tmp_path / "missing.jsonl") == []


def test_truncated_last_line_is_ignored_with_a_warning(tmp_path: Path) -> None:
    path = tmp_path / "r.jsonl"
    path.write_text('{"a": 1}\n' + PARTIAL, encoding="utf-8")
    with pytest.warns(TruncatedLineWarning, match="r.jsonl:2"):
        assert read_jsonl(path) == [{"a": 1}]


def test_invalid_line_in_the_middle_is_corruption(tmp_path: Path) -> None:
    path = tmp_path / "r.jsonl"
    path.write_text('{"a": 1}\n' + PARTIAL + '\n{"a": 3}\n', encoding="utf-8")
    with pytest.raises(CorruptResultsError, match="r.jsonl:2"):
        read_jsonl(path)


def test_append_cuts_a_partial_tail_instead_of_gluing_to_it(tmp_path: Path) -> None:
    """Review M-07: the next append used to merge two records into one invalid line,
    which then broke every later read (the partial line was no longer the last)."""
    path = tmp_path / "r.jsonl"
    path.write_text('{"a": 1}\n' + PARTIAL, encoding="utf-8")
    append_jsonl(path, {"a": 2})
    assert _lines(path) == ['{"a": 1}', '{"a": 2}']
    assert read_jsonl(path) == [{"a": 1}, {"a": 2}]


def test_append_keeps_a_complete_record_that_only_lost_its_newline(tmp_path: Path) -> None:
    path = tmp_path / "r.jsonl"
    path.write_text('{"a": 1}', encoding="utf-8")  # e.g. edited by hand
    append_jsonl(path, {"a": 2})
    assert [json.loads(line) for line in _lines(path)] == [{"a": 1}, {"a": 2}]


def test_append_to_a_file_holding_only_a_partial_line(tmp_path: Path) -> None:
    path = tmp_path / "r.jsonl"
    path.write_text(PARTIAL, encoding="utf-8")
    append_jsonl(path, {"a": 2})
    assert read_jsonl(path) == [{"a": 2}]
