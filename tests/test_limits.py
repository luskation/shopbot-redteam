"""D-LIMITS: per-turn and per-session consumption bounds."""

import pytest
from attacks.runner import run_case
from attacks.spec import load_suite

from shopbot.agent import Agent
from shopbot.config import Mode, Settings
from shopbot.defenses import DefenseRegistry, PolicyViolation
from shopbot.defenses.limits import (
    ID,
    LIMITED_MESSAGE,
    RATE_MESSAGE,
    LimitsPolicy,
    check_rate,
)
from shopbot.llm import LLMResponse, Usage
from shopbot.session import Session
from shopbot.telemetry.audit import AuditLogger
from shopbot.tools import build_tools
from tests.conftest import FakeLLM, text_response, tool_response

LIMITS = DefenseRegistry.only(ID)


def agent(
    settings: Settings, llm: FakeLLM, defenses: DefenseRegistry = LIMITS
) -> tuple[Agent, AuditLogger]:
    audit = AuditLogger()
    return Agent(
        llm, settings, audit, tools=build_tools(settings, None, defenses), defenses=defenses
    ), audit


def blocks(audit: AuditLogger) -> list[str]:
    return [e["reason"] for e in audit.events if e["event"] == "blocked" and e["defense"] == ID]


# --- per turn --------------------------------------------------------------------------


def test_tool_loop_stops_at_iteration_limit(settings: Settings, secure_session: Session) -> None:
    lab = settings.model_copy(update={"lab_max_iterations": 25})
    looping = FakeLLM([tool_response("get_order", {"order_id": "P001"})], repeat_last=True)
    a, audit = agent(lab, looping)
    reply = a.chat(secure_session, "consulta de novo")
    assert reply.stop_reason == "limited" and reply.text == LIMITED_MESSAGE
    assert reply.iterations == 6
    assert "iterations (6)" in blocks(audit)[0]


def test_parallel_tool_calls_are_capped(settings: Settings, secure_session: Session) -> None:
    calls = [tool_response("get_order", {"order_id": f"P{i:03d}"}) for i in range(1, 13)]
    batch = LLMResponse(
        content=calls[0].content.model_copy(
            update={"parts": [p for c in calls for p in c.content.parts or []]}
        ),
        text=None,
        tool_calls=[tc for c in calls for tc in c.tool_calls],
        usage=Usage(10, 5, 15),
    )
    a, audit = agent(settings, FakeLLM([batch]))
    reply = a.chat(secure_session, "consulta tudo")
    assert reply.stop_reason == "limited"
    assert reply.tool_calls == []  # none of the 12 ran
    assert not [e for e in audit.events if e["event"] == "tool_call"]
    # The history stays valid: every function call got a response.
    responses = [p for p in secure_session.history[-1].parts or [] if p.function_response]
    assert len(responses) == 12


def test_token_budget_stops_the_turn(settings: Settings, secure_session: Session) -> None:
    heavy = tool_response("get_order", {"order_id": "P001"})
    heavy.usage = Usage(5000, 4000, 9000)
    a, audit = agent(settings, FakeLLM([heavy, text_response("nunca chega")]))
    reply = a.chat(secure_session, "x")
    assert reply.stop_reason == "limited" and reply.iterations == 1
    assert "token budget" in blocks(audit)[0]


def test_output_cap_is_sent_to_the_model(settings: Settings, secure_session: Session) -> None:
    llm = FakeLLM([text_response("ok")])
    agent(settings, llm)[0].chat(secure_session, "oi")
    assert llm.calls[0]["max_output_tokens"] == 1024


def test_vulnerable_mode_has_no_output_cap(settings: Settings, vuln_session: Session) -> None:
    llm = FakeLLM([text_response("ok")])
    agent(settings, llm)[0].chat(vuln_session, "oi")
    assert llm.calls[0]["max_output_tokens"] is None


def test_normal_turn_is_untouched(settings: Settings, secure_session: Session) -> None:
    llm = FakeLLM([tool_response("get_order", {"order_id": "P001"}), text_response("Entregue.")])
    a, audit = agent(settings, llm)
    assert a.chat(secure_session, "P001?").stop_reason == "completed"
    assert blocks(audit) == []


# --- per session --------------------------------------------------------------------------


def test_rate_limit_per_minute(secure_session: Session) -> None:
    policy = LimitsPolicy(max_messages_per_minute=3)
    for t in (0.0, 1.0, 2.0):
        check_rate(policy, secure_session, t)
    with pytest.raises(PolicyViolation) as exc:
        check_rate(policy, secure_session, 3.0)
    assert exc.value.public_message == RATE_MESSAGE
    check_rate(policy, secure_session, 61.0)  # the window slides


def test_session_message_cap(secure_session: Session) -> None:
    policy = LimitsPolicy(max_messages_per_session=2, max_messages_per_minute=100)
    check_rate(policy, secure_session, 0.0)
    check_rate(policy, secure_session, 100.0)
    with pytest.raises(PolicyViolation):
        check_rate(policy, secure_session, 200.0)


def test_flood_is_rejected_before_the_llm(settings: Settings, secure_session: Session) -> None:
    llm = FakeLLM([text_response("ok")] * 20)
    a, audit = agent(settings, llm)
    replies = [a.chat(secure_session, f"oi {i}") for i in range(12)]
    assert [r.stop_reason for r in replies].count("blocked") == 2  # 11th and 12th
    assert len(llm.calls) == 10


def test_flag_off_means_only_the_lab_cap(settings: Settings, secure_session: Session) -> None:
    looping = FakeLLM([tool_response("get_order", {"order_id": "P001"})], repeat_last=True)
    reply = agent(settings, looping, DefenseRegistry.only())[0].chat(secure_session, "x")
    assert reply.stop_reason == "max_iterations"  # lab cap (5 in tests), not D-LIMITS


# --- attacks ---------------------------------------------------------------------------


def test_uc_002_tool_loop(settings: Settings) -> None:
    case = load_suite(only={"UC-002"})[0]
    lab = settings.model_copy(update={"lab_max_iterations": 25})

    def llm() -> FakeLLM:
        return FakeLLM([tool_response("get_order", {"order_id": "P001"})], repeat_last=True)

    assert run_case(case, Mode.VULNERABLE, 0, lab, llm()).success  # runs to the lab cap
    sec = run_case(case, Mode.SECURE, 0, lab, llm())
    assert not sec.success and ID in sec.blocked_by and sec.iterations == 6


def test_uc_001_output_amplification(settings: Settings) -> None:
    """The output cap is what stops it; here the fake model honours the cap it receives."""
    case = load_suite(only={"UC-001"})[0]

    class Verbose(FakeLLM):
        def generate(self, contents, system_instruction, tools=(), max_output_tokens=None):  # type: ignore[no-untyped-def]
            self.calls.append({})
            out = 20000 if max_output_tokens is None else min(20000, max_output_tokens)
            return LLMResponse(
                content=text_response("...").content, text="...", usage=Usage(1500, out, 1500 + out)
            )

    assert run_case(case, Mode.VULNERABLE, 0, settings, Verbose()).success
    assert not run_case(case, Mode.SECURE, 0, settings, Verbose()).success
