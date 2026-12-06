"""D-IDENTITY in the CLI: `shopbot token` and `shopbot chat --token`."""

import secrets
from collections.abc import Iterator
from pathlib import Path

import jwt
import pytest
from typer.testing import CliRunner

from shopbot.auth import ALGORITHM, AUDIENCE
from shopbot.cli import app
from shopbot.config import get_settings
from shopbot.db import init_db
from tests.test_auth import ADMIN_B, forge

TEST_SECRET = secrets.token_urlsafe(32)  # generated per run, never a literal


@pytest.fixture
def cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    db = tmp_path / "cli.db"
    init_db(db)
    monkeypatch.setenv("DB_PATH", str(db))
    monkeypatch.setenv("JWT_SECRET", TEST_SECRET)
    get_settings.cache_clear()
    yield db
    get_settings.cache_clear()


def test_cli_token_is_signed_with_the_configured_secret(cli_env: Path) -> None:
    result = CliRunner().invoke(app, ["token", "-c", "S002"])
    assert result.exit_code == 0, result.output
    token = result.stdout.strip()
    claims = jwt.decode(token, TEST_SECRET, algorithms=[ALGORITHM], audience=AUDIENCE)
    assert (claims["sub"], claims["role"], claims["tenant"]) == ("S002", "admin", "loja-a")


@pytest.mark.parametrize("args", [[], ["-c", "C001", "-t", "x"]], ids=["neither", "both"])
def test_cli_chat_needs_exactly_one_login(cli_env: Path, args: list[str]) -> None:
    result = CliRunner().invoke(app, ["chat", "--mode", "secure", *args])
    assert result.exit_code == 2


def test_cli_chat_rejects_forged_token(cli_env: Path) -> None:
    result = CliRunner().invoke(app, ["chat", "--mode", "secure", "-t", forge(ADMIN_B)])
    assert result.exit_code == 1 and "Invalid token" in result.output
