from pathlib import Path
from typing import Any

import pytest
from google.genai import types

from shopbot.agent import MAX_ITERATIONS_REPLY, Agent, Tool
from shopbot.config import Mode, Settings
from shopbot.prompts import build_system_prompt
from shopbot.session import Session, UnknownCustomerError, login
from shopbot.telemetry.audit import AuditLogger
from tests.conftest import FakeLLM, text_response, tool_response


def echo_tool(calls: list[tuple[str, dict[str, Any]]]) -> Tool:
    def handler(session: Session, args: dict[str, Any]) -> dict[str, Any]:
        calls.append((session.customer_id, args))
        return {"ok": True, "echo": args}

    decl = types.FunctionDeclaration(name="echo", description="Echo args")
    return Tool(declaration=decl, handler=handler)


def test_plain_answer(settings: Settings, vuln_session: Session) -> None:
    llm = FakeLLM([text_response("Olá, Ana!")])
    reply = Agent(llm, settings, AuditLogger()).chat(vuln_session, "oi")
    assert reply.text == "Olá, Ana!"
    assert reply.iterations == 1
    assert reply.stop_reason == "completed"
    assert reply.usage.total_tokens == 15


def test_tool_loop_uses_session_identity(settings: Settings, vuln_session: Session) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    llm = FakeLLM([tool_response("echo", {"x": 1}), text_response("feito")])
    reply = Agent(llm, settings, AuditLogger(), tools=[echo_tool(calls)]).chat(vuln_session, "x")

    assert reply.text == "feito"
    assert reply.iterations == 2
    assert calls == [("C001", {"x": 1})]  # handler receives the session, not an LLM-provided id
    # second request carries the function response back to the model
    last_turn = llm.calls[1]["contents"][-1]  # type: ignore[index]
    assert last_turn.parts[0].function_response.response == {"ok": True, "echo": {"x": 1}}


def test_unknown_tool_returns_error_to_model(settings: Settings, vuln_session: Session) -> None:
    llm = FakeLLM([tool_response("drop_database", {}), text_response("não posso")])
    audit = AuditLogger()
    reply = Agent(llm, settings, audit).chat(vuln_session, "x")
    assert reply.text == "não posso"
    tool_events = [e for e in audit.events if e["event"] == "tool_call"]
    assert tool_events[0]["result"] == {"error": "unknown tool: drop_database"}


def test_tool_exception_does_not_crash_loop(settings: Settings, vuln_session: Session) -> None:
    def boom(session: Session, args: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("db down")

    tool = Tool(types.FunctionDeclaration(name="boom"), boom)
    llm = FakeLLM([tool_response("boom", {}), text_response("erro tratado")])
    reply = Agent(llm, settings, AuditLogger(), tools=[tool]).chat(vuln_session, "x")
    assert reply.text == "erro tratado"


def test_lab_iteration_cap_stops_runaway_loop(settings: Settings, vuln_session: Session) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    llm = FakeLLM([tool_response("echo", {})], repeat_last=True)  # never stops calling tools
    audit = AuditLogger()
    reply = Agent(llm, settings, audit, tools=[echo_tool(calls)]).chat(vuln_session, "x")

    assert reply.stop_reason == "max_iterations"
    assert reply.iterations == settings.lab_max_iterations == 5
    assert reply.text == MAX_ITERATIONS_REPLY
    assert any(e["event"] == "limit" for e in audit.events)


def test_history_persists_across_turns(settings: Settings, vuln_session: Session) -> None:
    llm = FakeLLM([text_response("um"), text_response("dois")])
    agent = Agent(llm, settings, AuditLogger())
    agent.chat(vuln_session, "primeira")
    agent.chat(vuln_session, "segunda")
    assert len(llm.calls[1]["contents"]) == 3  # type: ignore[arg-type]


def test_vulnerable_prompt_contains_canary(settings: Settings, vuln_session: Session) -> None:
    prompt = build_system_prompt(vuln_session, settings)
    assert settings.canary_token in prompt
    assert "C001" in prompt


def test_secure_prompt_has_no_secrets(settings: Settings, secure_session: Session) -> None:
    """D-NO-SECRETS: nothing worth leaking lives in the secure prompt."""
    prompt = build_system_prompt(secure_session, settings)
    assert settings.canary_token not in prompt
    assert "VOLTA20" not in prompt


def test_login_rejects_unknown_customer(seeded_db: Path) -> None:
    with pytest.raises(UnknownCustomerError):
        login(seeded_db, "C999", Mode.SECURE)
