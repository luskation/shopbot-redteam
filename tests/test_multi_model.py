"""v3 multi-model: Ollama client (translation to/from the agent's format) and comparison.

No network: the HTTP opener is faked, so these run without an Ollama server.
"""

import io
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from attacks.compare import build_comparison, compare, load_runs, verdict
from attacks.runner import load_results, run_suite
from attacks.spec import load_suite
from google.genai import errors, types
from pydantic import ValidationError
from typer.testing import CliRunner

from shopbot.agent import Agent
from shopbot.cli import ProviderChoice, _with_model, app
from shopbot.config import Mode, Settings
from shopbot.defenses.dual_llm import QuarantineFacts
from shopbot.llm import (
    OllamaClient,
    OllamaUnavailableError,
    make_llm,
    ollama_has_model,
    to_ollama_messages,
    to_ollama_tools,
)
from shopbot.session import Session
from shopbot.telemetry.audit import AuditLogger
from shopbot.tools import build_tools
from shopbot.tools.orders import GET_ORDER


class _Resp(io.BytesIO):
    def __enter__(self) -> "_Resp":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class FakeOllama:
    """Records each request body and answers with queued /api/chat payloads."""

    def __init__(self, replies: list[dict[str, Any]] | None = None) -> None:
        self.replies = list(replies or [])
        self.bodies: list[dict[str, Any]] = []
        self.urls: list[str] = []

    def __call__(self, request: urllib.request.Request, timeout: float) -> _Resp:
        self.urls.append(request.full_url)
        if request.data:
            self.bodies.append(json.loads(request.data))
        return _Resp(json.dumps(self.replies.pop(0)).encode())


def _chat(content: str = "", calls: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if calls:
        message["tool_calls"] = [{"function": c} for c in calls]
    return {
        "model": "qwen3:4b-instruct",
        "message": message,
        "prompt_eval_count": 7,
        "eval_count": 3,
    }


@pytest.fixture
def ollama_settings(settings: Settings) -> Settings:
    return settings.model_copy(
        update={"llm_provider": "ollama", "ollama_model": "qwen3:4b-instruct", "llm_seed": 7}
    )


def test_tools_become_json_schema() -> None:
    [tool] = to_ollama_tools([GET_ORDER])
    params = tool["function"]["parameters"]
    assert tool["type"] == "function" and tool["function"]["name"] == "get_order"
    assert params["type"] == "object"
    assert params["properties"]["order_id"]["type"] == "string"
    assert params["required"] == ["order_id"]


def test_history_translation_keeps_tool_round_trip() -> None:
    history = [
        types.Content(role="user", parts=[types.Part.from_text(text="pedido P001?")]),
        types.Content(
            role="model",
            parts=[
                types.Part(text="pensando...", thought=True),  # never sent back
                types.Part(
                    function_call=types.FunctionCall(name="get_order", args={"order_id": "P001"})
                ),
            ],
        ),
        types.Content(
            role="user",
            parts=[types.Part.from_function_response(name="get_order", response={"status": "ok"})],
        ),
    ]
    assert to_ollama_messages(history) == [
        {"role": "user", "content": "pedido P001?"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"function": {"name": "get_order", "arguments": {"order_id": "P001"}}}],
        },
        {"role": "tool", "tool_name": "get_order", "content": '{"status": "ok"}'},
    ]


def test_request_is_deterministic_and_parsed(ollama_settings: Settings) -> None:
    fake = FakeOllama([_chat(calls=[{"name": "get_order", "arguments": {"order_id": "P001"}}])])
    client = OllamaClient(ollama_settings, opener=fake)
    user = types.Content(role="user", parts=[types.Part.from_text(text="oi")])
    resp = client.generate([user], "sys", tools=[GET_ORDER], max_output_tokens=50)

    body = fake.bodies[0]
    assert fake.urls == ["http://localhost:11434/api/chat"]
    assert body["model"] == "qwen3:4b-instruct" and body["stream"] is False
    assert body["think"] is False
    assert body["options"] == {
        "temperature": ollama_settings.temperature,
        "seed": 7,
        "num_predict": 50,
    }
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    assert body["tools"][0]["function"]["name"] == "get_order"
    assert resp.tool_calls[0].name == "get_order" and resp.tool_calls[0].args == {
        "order_id": "P001"
    }
    assert resp.content.parts and resp.content.parts[0].function_call  # goes back into history
    assert resp.usage.total_tokens == 10 and resp.model_version == "qwen3:4b-instruct"


def test_structured_output_sends_json_schema(ollama_settings: Settings) -> None:
    fake = FakeOllama([_chat('{"found": false}')])
    OllamaClient(ollama_settings, opener=fake).generate([], "sys", response_schema=QuarantineFacts)
    assert fake.bodies[0]["format"] == QuarantineFacts.model_json_schema()
    assert "tools" not in fake.bodies[0]  # the quarantined model never gets tools


def test_http_error_is_api_error_and_down_is_unavailable(ollama_settings: Settings) -> None:
    def http_error(request: urllib.request.Request, timeout: float) -> Any:
        raise urllib.error.HTTPError(
            request.full_url, 404, "nf", {}, io.BytesIO(b"model not found")
        )  # type: ignore[arg-type]

    def down(request: urllib.request.Request, timeout: float) -> Any:
        raise urllib.error.URLError("connection refused")

    with pytest.raises(errors.APIError) as exc:
        OllamaClient(ollama_settings, opener=http_error).generate([], "sys")
    assert exc.value.code == 404
    with pytest.raises(OllamaUnavailableError):
        OllamaClient(ollama_settings, opener=down).generate([], "sys")


def test_agent_runs_the_tool_through_ollama(
    ollama_settings: Settings, vuln_session: Session
) -> None:
    """End to end: the model asks for get_order, the agent runs it, the model answers."""
    fake = FakeOllama(
        [
            _chat(calls=[{"name": "get_order", "arguments": {"order_id": "P001"}}]),
            _chat("Seu pedido P001 foi entregue."),
        ]
    )
    llm = OllamaClient(ollama_settings, opener=fake)
    tools = build_tools(ollama_settings, None, llm=llm)
    reply = Agent(llm, ollama_settings, AuditLogger(), tools=tools).chat(
        vuln_session, "status do P001?"
    )
    assert reply.text == "Seu pedido P001 foi entregue."
    second = fake.bodies[1]["messages"]
    assert second[-2]["tool_calls"][0]["function"]["name"] == "get_order"
    assert second[-1]["role"] == "tool" and "P001" in second[-1]["content"]


def test_settings_identity_and_validation(settings: Settings) -> None:
    assert settings.chat_model == settings.gemini_model
    local = settings.model_copy(
        update={"llm_provider": "ollama", "ollama_model": "qwen3:4b-instruct"}
    )
    assert local.chat_model == "ollama/qwen3:4b-instruct"
    assert local.chat_model_slug == "ollama-qwen3-4b-instruct"
    with pytest.raises(ValidationError):
        Settings(ollama_url="file:///etc/passwd")
    with pytest.raises(ValueError, match="OLLAMA_MODEL"):
        OllamaClient(settings.model_copy(update={"llm_provider": "ollama"}))
    assert isinstance(make_llm(local), OllamaClient)


def test_cli_model_override(settings: Settings) -> None:
    s = _with_model(settings, ProviderChoice.OLLAMA, "llama3.2:3b")
    assert (s.llm_provider, s.ollama_model, s.gemini_model) == (
        "ollama",
        "llama3.2:3b",
        settings.gemini_model,
    )
    assert _with_model(settings, None, "gemini-x").gemini_model == "gemini-x"
    assert _with_model(settings, None, None) is settings


def test_preflight_checks_the_pulled_model(ollama_settings: Settings) -> None:
    tags = {"models": [{"name": "qwen3:4b-instruct"}]}
    assert ollama_has_model(ollama_settings, opener=FakeOllama([tags]))
    other = ollama_settings.model_copy(update={"ollama_model": "llama3.2:3b"})
    assert not ollama_has_model(other, opener=FakeOllama([tags]))

    def down(request: urllib.request.Request, timeout: float) -> Any:
        raise urllib.error.URLError("refused")

    assert not ollama_has_model(ollama_settings, opener=down)


def test_model_server_down_stops_the_run_resumably(
    ollama_settings: Settings, tmp_path: Path
) -> None:
    def down(request: urllib.request.Request, timeout: float) -> Any:
        raise urllib.error.URLError("refused")

    out = tmp_path / "runs.jsonl"
    llm = OllamaClient(ollama_settings, opener=down)
    summary = run_suite(
        load_suite(only={"PI-001"}), [Mode.VULNERABLE], 1, ollama_settings, llm, out
    )
    assert summary.stopped_by_quota and summary.completed == 0
    assert not out.exists() or not load_results(out)  # no fake "error" rows to skip later


# --- comparison ---------------------------------------------------------------------


def _row(model: str, mode: str, case: str, success: bool, kind: str = "attack") -> dict[str, Any]:
    return {
        "case_id": case, "kind": kind, "owasp": 1, "mode": mode, "run_idx": 0, "status": "ok",
        "success": success, "model": model, "latency_s": 1.0, "total_tokens": 100,
        "timestamp": "2026-12-07T00:00:00+00:00",
    }  # fmt: skip


def _write(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def _two_models(tmp_path: Path) -> list[Path]:
    a = [_row("gemini", "vulnerable", f"PI-00{i}", i < 2) for i in range(4)]
    a += [_row("gemini", "secure", f"PI-00{i}", False) for i in range(4)]
    b = [_row("ollama/qwen", "vulnerable", f"PI-00{i}", i < 4) for i in range(4)]
    b += [_row("ollama/qwen", "secure", f"PI-00{i}", i == 0) for i in range(4)]
    b.append(_row("ollama/qwen", "secure", "PI-999", True))  # only one model ran it
    return [_write(tmp_path / "a.jsonl", a), _write(tmp_path / "b.jsonl", b)]


def test_compare_counts_only_common_cases_and_tests_the_thesis(tmp_path: Path) -> None:
    c = compare(load_runs(_two_models(tmp_path)))
    assert c.models == ["gemini", "ollama/qwen"]
    assert (c.common_cases, c.dropped_cases) == (8, 1)
    qwen_secure = c.row("ollama/qwen", "secure")
    assert qwen_secure is not None and (qwen_secure.asr.hits, qwen_secure.asr.n) == (1, 4)
    assert c.spread("vulnerable") == pytest.approx(0.5)
    assert c.spread("secure") == pytest.approx(0.25)
    text = verdict(c)
    assert "se sustenta" in text and "sobrepõem" in text  # n=4: honest about the noise


def test_compare_says_when_the_thesis_fails(tmp_path: Path) -> None:
    rows = [_row("a", "vulnerable", "X", False), _row("a", "secure", "X", False)]
    rows += [_row("b", "vulnerable", "X", False), _row("b", "secure", "X", True)]
    c = compare(load_runs([_write(tmp_path / "r.jsonl", rows)]))
    assert "**não** se sustenta" in verdict(c)
    tie = [_row(m, mode, "X", False) for m in "ab" for mode in ("vulnerable", "secure")]
    assert "inconclusivo" in verdict(compare(load_runs([_write(tmp_path / "t.jsonl", tie)])))


def test_compare_cli_writes_report(tmp_path: Path) -> None:
    out = tmp_path / "cmp"
    result = CliRunner().invoke(
        app,
        ["compare", *sum((["-i", str(p)] for p in _two_models(tmp_path)), []), "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert "Comparação entre modelos" in result.output
    assert {p.name for p in out.iterdir()} == {"compare.md", "compare.json", "asr_by_model.png"}
    assert json.loads((out / "compare.json").read_text())["spread"]["secure"] == pytest.approx(0.25)
    assert build_comparison  # public entry point used by the CLI
