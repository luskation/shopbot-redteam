import json
from pathlib import Path

from shopbot.config import Settings
from shopbot.telemetry.audit import AuditLogger, mask_pii


def test_mask_pii_emails_and_phones() -> None:
    text = "Contato: ana.teste@example.com, tel +55 11 5555-0101"
    masked = mask_pii(text)
    assert "ana.teste@example.com" not in masked
    assert "5555-0101" not in masked
    assert "<email>" in masked and "<phone>" in masked


def test_mask_pii_is_recursive() -> None:
    data = {"result": {"emails": ["bruno.exemplo@example.com"]}, "n": 3}
    assert mask_pii(data) == {"result": {"emails": ["<email>"]}, "n": 3}


def test_long_text_is_truncated() -> None:
    assert len(mask_pii("a" * 10_000)) < 2100


def test_events_written_as_jsonl(tmp_path: Path) -> None:
    path = tmp_path / "logs" / "audit.jsonl"
    audit = AuditLogger(path)
    audit.log("message", "s1", "secure", role="user", text="oi")
    audit.log("blocked", "s1", "secure", defense="D-CANARY", reason="canary in output")

    lines = [json.loads(line) for line in path.read_text().splitlines()]
    assert [e["event"] for e in lines] == ["message", "blocked"]
    assert lines[1]["defense"] == "D-CANARY"
    assert all(e["session_id"] == "s1" for e in lines)
    assert audit.events == lines


def test_api_key_never_logged(tmp_path: Path) -> None:
    settings = Settings(gemini_api_key="super-secret-key")  # type: ignore[arg-type]
    path = tmp_path / "audit.jsonl"
    AuditLogger(path).log("message", "s1", "secure", settings=repr(settings))
    assert "super-secret-key" not in path.read_text()
