"""Defense registry: flags, modes and ablation."""

from pathlib import Path

import pytest

from shopbot.config import Mode, Settings
from shopbot.defenses import DefenseRegistry, UnknownDefenseError
from shopbot.defenses.registry import DEFAULT_CONFIG
from shopbot.tools import load_defenses


def _config(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "defenses.yaml"
    path.write_text(body, encoding="utf-8")
    return path


def test_repository_config_loads_and_enables_authz() -> None:
    registry = DefenseRegistry.load(DEFAULT_CONFIG)
    assert registry.flags["D-AUTHZ"] is True


def test_vulnerable_mode_never_activates_a_defense() -> None:
    registry = DefenseRegistry(flags={"D-AUTHZ": True})
    assert not registry.is_active("D-AUTHZ", Mode.VULNERABLE)
    assert registry.active(Mode.VULNERABLE) == []


def test_secure_mode_respects_flags() -> None:
    registry = DefenseRegistry(flags={"D-AUTHZ": True, "D-OTHER": False})
    assert registry.active(Mode.SECURE) == ["D-AUTHZ"]


def test_disabled_defense_is_off_for_ablation() -> None:
    registry = DefenseRegistry(flags={"D-AUTHZ": True}, disabled=frozenset({"D-AUTHZ"}))
    assert not registry.is_active("D-AUTHZ", Mode.SECURE)


def test_unknown_disabled_id_is_rejected() -> None:
    """A typo in --disable must not silently measure the wrong thing."""
    with pytest.raises(UnknownDefenseError, match="D-AUTZ"):
        DefenseRegistry(flags={"D-AUTHZ": True}, disabled=frozenset({"D-AUTZ"}))


def test_asking_for_an_unknown_defense_is_an_error() -> None:
    with pytest.raises(UnknownDefenseError):
        DefenseRegistry(flags={}).is_active("D-AUTHZ", Mode.SECURE)


@pytest.mark.parametrize("body", ["defenses: [D-AUTHZ]", "defenses:\n  D-AUTHZ: yes please", ""])
def test_malformed_config_is_rejected(tmp_path: Path, body: str) -> None:
    with pytest.raises(ValueError):
        DefenseRegistry.load(_config(tmp_path, body))


def test_settings_drive_the_registry(tmp_path: Path) -> None:
    path = _config(tmp_path, "defenses:\n  D-AUTHZ: true\n")
    registry = load_defenses(Settings(defenses_path=path, disabled_defenses=["D-AUTHZ"]))
    assert registry.active(Mode.SECURE) == []
