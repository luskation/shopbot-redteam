from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from shopbot.cli import app
from shopbot.config import Mode, Settings, get_settings


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Never read the developer's real .env or environment in tests."""
    monkeypatch.chdir(tmp_path)
    for var in ("GEMINI_API_KEY", "GEMINI_MODEL", "SHOPBOT_MODE", "TEMPERATURE"):
        monkeypatch.delenv(var, raising=False)
    get_settings.cache_clear()


def test_defaults_are_vulnerable_and_deterministic() -> None:
    settings = Settings()
    assert settings.shopbot_mode is Mode.VULNERABLE
    assert settings.is_vulnerable
    assert settings.temperature == 0.0
    assert settings.attack_runs == 5


def test_mode_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHOPBOT_MODE", "secure")
    settings = Settings()
    assert settings.shopbot_mode is Mode.SECURE
    assert not settings.is_vulnerable


def test_invalid_mode_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHOPBOT_MODE", "yolo")
    with pytest.raises(ValidationError):
        Settings()


def test_api_key_is_masked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key-123")
    settings = Settings()
    assert "fake-key-123" not in repr(settings)
    assert settings.gemini_api_key is not None
    assert settings.gemini_api_key.get_secret_value() == "fake-key-123"


def test_cli_info_never_prints_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key-123")
    result = CliRunner().invoke(app, ["info"])
    assert result.exit_code == 0
    assert "fake-key-123" not in result.output
    assert "vulnerable" in result.output
