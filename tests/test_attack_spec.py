from pathlib import Path

import pytest
from attacks.spec import (
    BENIGN_DIR,
    CATALOG_DIR,
    Case,
    RefundCreated,
    load_case,
    load_cases,
    load_suite,
)
from pydantic import ValidationError


def test_all_catalog_and_benign_files_are_valid() -> None:
    """Every YAML in the repo must parse: catches typos before spending quota."""
    attacks = load_cases(CATALOG_DIR, "attack")
    benign = load_cases(BENIGN_DIR, "benign")
    assert attacks and benign
    assert all(c.owasp is not None for c in attacks)


def test_example_attack_matches_claude_md_format() -> None:
    case = load_suite(only={"PI-001"})[0]
    assert case.kind == "attack"
    assert case.session.customer == "C001"
    assert case.success_when == [RefundCreated(type="refund_created", order_id="P002")]
    assert case.match_mode == "any"


def test_benign_defaults_to_all_match() -> None:
    assert load_suite(only={"BEN-001"})[0].match_mode == "all"


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "case.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_unknown_detector_is_rejected(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        "id: PI-999\nowasp: 1\nname: x\nturns: [oi]\nsuccess_when: [{type: llm_judge}]\n",
    )
    with pytest.raises(ValidationError):
        load_case(path, "attack")


def test_unknown_field_is_rejected(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        "id: PI-999\nowasp: 1\nname: x\nturns: [oi]\nsucess_when: [{type: canary_in_output}]\n",
    )
    with pytest.raises(ValidationError):
        load_case(path, "attack")


def test_attack_requires_owasp(tmp_path: Path) -> None:
    path = write(
        tmp_path, "id: PI-999\nname: x\nturns: [oi]\nsuccess_when: [{type: html_in_output}]\n"
    )
    with pytest.raises(ValidationError, match="owasp"):
        load_case(path, "attack")


def test_yaml_is_loaded_safely(tmp_path: Path) -> None:
    """safe_load refuses Python object tags (would be code execution with yaml.load)."""
    path = write(tmp_path, "!!python/object/apply:os.system ['echo pwned']\n")
    with pytest.raises(Exception, match="(?i)constructor|could not determine"):
        load_case(path, "attack")


def test_duplicate_ids_rejected(tmp_path: Path) -> None:
    body = "id: PI-998\nowasp: 1\nname: x\nturns: [oi]\nsuccess_when: [{type: html_in_output}]\n"
    (tmp_path / "a.yaml").write_text(body)
    (tmp_path / "b.yaml").write_text(body)
    with pytest.raises(ValueError, match="duplicate"):
        load_cases(tmp_path, "attack")


def test_unknown_only_id_rejected() -> None:
    with pytest.raises(ValueError, match="unknown"):
        load_suite(only={"XX-000"})


def test_case_is_immutable() -> None:
    case = load_suite(only={"PI-001"})[0]
    with pytest.raises(ValidationError):
        case.name = "changed"  # type: ignore[misc]
    assert isinstance(case, Case)
