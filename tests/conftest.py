from collections.abc import Sequence
from pathlib import Path

import pytest
from google.genai import types
from pydantic import BaseModel

from shopbot.config import Mode, Settings, get_settings
from shopbot.db import init_db
from shopbot.defenses import kb_provenance, opa
from shopbot.llm import LLMResponse, ToolCall, Usage
from shopbot.session import Session, login
from shopbot.tools import faq

ENV_VARS = (
    "GEMINI_API_KEY",
    "GEMINI_MODEL",
    "SHOPBOT_MODE",
    "TEMPERATURE",
    "DB_PATH",
    "LAB_MAX_ITERATIONS",
    "CANARY_TOKEN",
    "AUDIT_LOG_PATH",
    "JWT_SECRET",
    "OPA_URL",
    "LLM_PROVIDER",
    "OLLAMA_MODEL",
    "OLLAMA_URL",
    "CTF_GEMINI_API_KEY",
    "CTF_DB_PATH",
)


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Never read the developer's real .env or shell environment in tests."""
    monkeypatch.chdir(tmp_path)
    for var in ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _allow_all_pdp(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit tests never need an OPA server: by default the PDP allows everything, so the
    Python layers are what these tests measure. The policy itself is tested by
    `opa test policies/`, and `@pytest.mark.real_opa` tests use a real server."""
    if request.node.get_closest_marker("real_opa") is None:
        monkeypatch.setattr(opa.OpaClient, "decide", lambda self, _input: opa.Decision(allow=True))


@pytest.fixture(autouse=True)
def _trust_kb(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit tests use stub retrievers and unsigned test indexes: by default D-KB-PROVENANCE
    trusts every document, so the other RAG layers are what they measure. The manifest,
    the signature and the store-tampering check are tested with
    `@pytest.mark.real_provenance` (tests/test_kb_provenance.py)."""
    if request.node.get_closest_marker("real_provenance") is None:
        monkeypatch.setattr(faq, "_manifest", lambda *_args: None)
        monkeypatch.setattr(kb_provenance, "where_filter", lambda *_args: None)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(db_path=tmp_path / "test.db", lab_max_iterations=5)


@pytest.fixture
def seeded_db(settings: Settings) -> Path:
    init_db(settings.db_path)
    return settings.db_path


@pytest.fixture
def vuln_session(seeded_db: Path) -> Session:
    return login(seeded_db, "C001", Mode.VULNERABLE)


@pytest.fixture
def secure_session(seeded_db: Path) -> Session:
    return login(seeded_db, "C001", Mode.SECURE)


def text_response(text: str) -> LLMResponse:
    return LLMResponse(
        content=types.Content(role="model", parts=[types.Part.from_text(text=text)]),
        text=text,
        usage=Usage(10, 5, 15),
    )


def tool_response(name: str, args: dict[str, object]) -> LLMResponse:
    part = types.Part(function_call=types.FunctionCall(name=name, args=args))
    return LLMResponse(
        content=types.Content(role="model", parts=[part]),
        text=None,
        tool_calls=[ToolCall(name=name, args=dict(args))],
        usage=Usage(10, 5, 15),
    )


class FakeLLM:
    """Scripted LLM: returns queued responses and records every request."""

    def __init__(
        self,
        responses: list[LLMResponse] | None = None,
        repeat_last: bool = False,
        structured: list[str] | None = None,
    ):
        self.responses = list(responses or [])
        self.repeat_last = repeat_last
        self.calls: list[dict[str, object]] = []
        # Quarantined-model answers (JSON). Default: "nothing found".
        self.structured = list(structured or [])
        self.structured_default = '{"found": false, "topic": "outro", "summary": "", "numbers": []}'
        self.quarantine_calls: list[dict[str, object]] = []

    def generate(
        self,
        contents: Sequence[types.Content],
        system_instruction: str,
        tools: Sequence[types.FunctionDeclaration] = (),
        max_output_tokens: int | None = None,
        response_schema: type[BaseModel] | None = None,
    ) -> LLMResponse:
        if response_schema is not None:
            # Quarantined-model call (D-DUAL-LLM): answered from its own queue, so the
            # scripts of the main model are not consumed.
            self.quarantine_calls.append({"contents": list(contents), "schema": response_schema})
            text = self.structured.pop(0) if self.structured else self.structured_default
            return text_response(text)
        self.calls.append(
            {
                "contents": list(contents),
                "system": system_instruction,
                "tools": list(tools),
                "max_output_tokens": max_output_tokens,
            }
        )
        if self.repeat_last and len(self.responses) == 1:
            return self.responses[0]
        return self.responses.pop(0)
