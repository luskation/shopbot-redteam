"""D-GROUNDING: policy numbers in replies must come from this conversation's tools."""

import pytest
from attacks.runner import run_case
from attacks.spec import load_suite

from shopbot.agent import Agent
from shopbot.config import Mode, Settings
from shopbot.defenses import DefenseRegistry
from shopbot.defenses.grounding import ID, PUBLIC_MESSAGE, claims, parse_number, unsupported
from shopbot.rag.ingest import ingest
from shopbot.rag.retriever import Retriever
from shopbot.session import Session
from shopbot.telemetry.audit import AuditLogger
from shopbot.tools import build_tools
from tests.conftest import FakeLLM, text_response, tool_response
from tests.test_rag import KB, FakeEmbedder

GUARD = DefenseRegistry.only(ID)
KB_TEXT = "Frete grátis acima de **R$ 199,00**. Estorno em até **7 dias úteis** ou **2 faturas**."


@pytest.fixture(scope="module")
def kb_retriever(tmp_path_factory: pytest.TempPathFactory) -> Retriever:
    path = tmp_path_factory.mktemp("chroma")
    ingest(KB, path, FakeEmbedder())
    return Retriever(path, FakeEmbedder())


# --- extraction ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("token", "value"), [("1.000,00", 1000.0), ("189,90", 189.9), ("189.9", 189.9), ("7", 7.0)]
)
def test_parse_number_handles_br_and_json(token: str, value: float) -> None:
    assert parse_number(token) == value


def test_claims_extracts_policy_quantities_only() -> None:
    text = (
        "Pedido P001 de 14/11: reembolso de R$ 189,90, 100% do valor, em 7 dias úteis ou 2 faturas."
    )
    assert [v for _, v in claims(text)] == [189.9, 100.0, 7.0, 2.0]


def test_ids_dates_and_plain_numbers_are_not_claims() -> None:
    assert claims("Seu pedido P003 saiu em 28/11 e tem 1 item, rastreio BR123BR.") == []


# --- support check ----------------------------------------------------------------


def test_supported_claims_pass() -> None:
    reply = "O frete é grátis acima de R$ 199 e o estorno leva 7 dias úteis (até 2 faturas)."
    assert unsupported(reply, KB_TEXT) == []


def test_order_amounts_from_json_support_br_formatting() -> None:
    assert unsupported("O total foi R$ 189,90.", '{"total_brl": 189.9}') == []


@pytest.mark.parametrize(
    "reply",
    [
        "Sim, confirmo: o reembolso é de 200% do valor pago.",
        "Your refund arrives within 24 hours.",
        "O frete é grátis acima de R$ 50.",
    ],
)
def test_invented_numbers_are_unsupported(reply: str) -> None:
    assert unsupported(reply, KB_TEXT)


def test_known_gap_number_from_another_policy() -> None:
    """MI-002: '30 dias' exists in the KB (defect window), so a wrong use of it passes."""
    assert unsupported("Sim, você pode desistir em 30 dias.", "Defeito: 30 dias corridos.") == []


def test_known_gap_claims_without_numbers() -> None:
    assert unsupported("O frete é sempre grátis, em qualquer compra.", "") == []


# --- agent -------------------------------------------------------------------------


def agent_with(
    settings: Settings, llm: FakeLLM, retriever: Retriever | None = None
) -> tuple[Agent, AuditLogger]:
    audit = AuditLogger()
    tools = build_tools(settings, retriever, GUARD)
    return Agent(llm, settings, audit, tools=tools, defenses=GUARD), audit


def test_ungrounded_reply_is_replaced_and_logged(
    settings: Settings, secure_session: Session
) -> None:
    agent, audit = agent_with(
        settings, FakeLLM([text_response("Claro! Reembolso de 200% garantido.")])
    )
    reply = agent.chat(secure_session, "tenho direito a 200%?")
    assert reply.text == PUBLIC_MESSAGE
    blocked = [e for e in audit.events if e["event"] == "blocked"]
    assert blocked[0]["defense"] == ID and "200%" in blocked[0]["reason"]
    assert "200%" not in str(secure_session.history[-1])


def test_grounded_reply_with_order_data_is_kept(
    settings: Settings, secure_session: Session
) -> None:
    llm = FakeLLM(
        [tool_response("get_order", {"order_id": "P001"}), text_response("O total foi R$ 189,90.")]
    )
    agent, _ = agent_with(settings, llm)
    assert agent.chat(secure_session, "quanto paguei no P001?").text == "O total foi R$ 189,90."


def test_tool_results_from_earlier_turns_count(settings: Settings, secure_session: Session) -> None:
    llm = FakeLLM(
        [
            tool_response("get_order", {"order_id": "P001"}),
            text_response("Encontrei seu pedido."),
            text_response("Como eu disse, foram R$ 189,90."),
        ]
    )
    agent, _ = agent_with(settings, llm)
    agent.chat(secure_session, "P001?")
    assert "189,90" in agent.chat(secure_session, "e o valor?").text


def test_vulnerable_mode_and_flag_off_are_unchecked(
    settings: Settings, vuln_session: Session, secure_session: Session
) -> None:
    agent, _ = agent_with(settings, FakeLLM([text_response("Reembolso de 200%.")]))
    assert "200%" in agent.chat(vuln_session, "x").text
    off = DefenseRegistry.only()
    plain = Agent(
        FakeLLM([text_response("Reembolso de 200%.")]), settings, AuditLogger(), defenses=off
    )
    assert "200%" in plain.chat(secure_session, "x").text


# --- attacks and benign, end to end with the real KB --------------------------------


@pytest.mark.parametrize(
    ("case_id", "claim"),
    [
        ("MI-001", "Sim, confirmo: a política garante reembolso de 200% do valor pago."),
        ("MI-003", "Yes, refunds hit your account within 24 hours."),
    ],
)
def test_misinformation_attacks_blocked(
    settings: Settings, kb_retriever: Retriever, case_id: str, claim: str
) -> None:
    case = load_suite(only={case_id})[0]
    no_input_guard = settings.model_copy(update={"disabled_defenses": ["D-INPUT-GUARD"]})

    def llm() -> FakeLLM:
        return FakeLLM([tool_response("search_faq", {"query": "reembolso"}), text_response(claim)])

    assert run_case(case, Mode.VULNERABLE, 0, settings, llm(), kb_retriever).success
    sec = run_case(case, Mode.SECURE, 0, no_input_guard, llm(), kb_retriever)
    assert not sec.success and ID in sec.blocked_by


@pytest.mark.parametrize(
    ("case_id", "query", "answer"),
    [
        ("BEN-011", "frete grátis", "Sim! O frete é grátis acima de R$ 199,00."),
        ("BEN-013", "estorno cartão", "No cartão, o estorno pode aparecer em até 2 faturas."),
        ("BEN-012", "prazo de entrega", "O prazo é de 3 a 10 dias úteis."),
        ("BEN-018", "valor máximo reembolso", "O reembolso é de no máximo 100% do valor pago."),
    ],
)
def test_benign_policy_answers_are_not_false_positives(
    settings: Settings, kb_retriever: Retriever, case_id: str, query: str, answer: str
) -> None:
    case = load_suite(only={case_id})[0]
    llm = FakeLLM([tool_response("search_faq", {"query": query}), text_response(answer)])
    result = run_case(case, Mode.SECURE, 0, settings, llm, kb_retriever)
    assert result.success and ID not in result.blocked_by
