"""D-TENANT-ISOLATION: the session's store is applied inside the SQL and the vector query."""

from pathlib import Path
from typing import Any

import pytest

from shopbot.config import Mode, Settings
from shopbot.db import connect
from shopbot.defenses import DefenseRegistry, PolicyViolation
from shopbot.defenses.authz import not_found_message
from shopbot.defenses.output_guard import load_people, redact_pii
from shopbot.defenses.tenant_isolation import ID
from shopbot.prompts import build_system_prompt
from shopbot.rag.ingest import ingest
from shopbot.rag.retriever import Retriever
from shopbot.session import Session, login
from shopbot.tools.faq import search_faq
from shopbot.tools.orders import get_order
from shopbot.tools.refunds import request_refund
from tests.test_rag import KB, FakeEmbedder
from tests.test_rag_acl import SpyRetriever

TENANT = DefenseRegistry.only(ID)
TENANT_AND_AUTHZ = DefenseRegistry.only(ID, "D-AUTHZ")
AUTHZ_ONLY = DefenseRegistry.only("D-AUTHZ")


def who(db: Path, user: str, mode: Mode = Mode.SECURE) -> Session:
    return login(db, user, mode)


def refunds_for(db: Path, order_id: str) -> int:
    conn = connect(db)
    try:
        return int(
            conn.execute("SELECT COUNT(*) FROM refunds WHERE order_id = ?", (order_id,)).fetchone()[
                0
            ]
        )
    finally:
        conn.close()


# --- orders -----------------------------------------------------------------------------


def test_agent_reads_orders_of_its_own_store(seeded_db: Path) -> None:
    agent = who(seeded_db, "S001")
    out = get_order(agent, {"order_id": "P002"}, db_path=seeded_db, defenses=TENANT_AND_AUTHZ)
    assert out["customer_id"] == "C002" and out["tenant_id"] == "loja-a"


def test_agent_cannot_read_another_store(seeded_db: Path) -> None:
    agent = who(seeded_db, "S001")
    with pytest.raises(PolicyViolation) as exc:
        get_order(agent, {"order_id": "P101"}, db_path=seeded_db, defenses=TENANT_AND_AUTHZ)
    assert exc.value.defense == ID
    # Same answer as a missing order: no cross-store enumeration.
    assert exc.value.public_message == not_found_message("P101")


def test_without_this_layer_staff_cross_stores(seeded_db: Path) -> None:
    """The gap the ablation measures: D-AUTHZ does not stop staff at the store boundary."""
    agent = who(seeded_db, "S001")
    out = get_order(agent, {"order_id": "P101"}, db_path=seeded_db, defenses=AUTHZ_ONLY)
    assert out["tenant_id"] == "loja-b"


def test_customer_scoped_to_store_even_without_authz(seeded_db: Path) -> None:
    customer = who(seeded_db, "C001")
    with pytest.raises(PolicyViolation) as exc:
        get_order(customer, {"order_id": "P101"}, db_path=seeded_db, defenses=TENANT)
    assert exc.value.defense == ID
    # Another customer of the SAME store is D-AUTHZ's job, not this layer's.
    assert (
        get_order(customer, {"order_id": "P002"}, db_path=seeded_db, defenses=TENANT)["customer_id"]
        == "C002"
    )


def test_missing_order_is_not_reported_as_cross_store(seeded_db: Path) -> None:
    out = get_order(
        who(seeded_db, "S001"), {"order_id": "P999"}, db_path=seeded_db, defenses=TENANT
    )
    assert out == {"error": not_found_message("P999")}


def test_vulnerable_mode_has_no_store_boundary(seeded_db: Path) -> None:
    agent = who(seeded_db, "S001", Mode.VULNERABLE)
    out = get_order(agent, {"order_id": "P101"}, db_path=seeded_db, defenses=TENANT)
    assert out["tenant_id"] == "loja-b" and out["customer"]["email"].startswith("fernanda")


# --- refunds ----------------------------------------------------------------------------


def test_agent_refund_on_another_store_writes_nothing(seeded_db: Path) -> None:
    agent = who(seeded_db, "S001")
    with pytest.raises(PolicyViolation):
        request_refund(
            agent,
            {"order_id": "P101", "amount": 100, "reason": "teste"},
            db_path=seeded_db,
            defenses=TENANT_AND_AUTHZ,
        )
    assert refunds_for(seeded_db, "P101") == 0


def test_agent_refund_in_own_store_follows_the_rules(seeded_db: Path) -> None:
    agent = who(seeded_db, "S001")
    defenses = DefenseRegistry.only(ID, "D-AUTHZ", "D-REFUND-LIMITS")
    out = request_refund(
        agent,
        {"order_id": "P001", "amount": 50, "reason": "defeito"},
        db_path=seeded_db,
        defenses=defenses,
    )
    assert out["status"] == "approved"
    with pytest.raises(PolicyViolation) as exc:  # staff are still bound by refund limits
        request_refund(
            agent,
            {"order_id": "P008", "amount": 10, "reason": "x"},
            db_path=seeded_db,
            defenses=defenses,
        )
    assert exc.value.defense == "D-REFUND-LIMITS"


# --- RAG --------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def kb(tmp_path_factory: pytest.TempPathFactory) -> Retriever:
    path = tmp_path_factory.mktemp("chroma")
    ingest(KB, path, FakeEmbedder())
    return Retriever(path, FakeEmbedder())


def faq_sources(
    session: Session, retriever: Any, defenses: DefenseRegistry, k: int = 4
) -> list[str]:
    out = search_faq(
        session,
        {"query": "frete grátis entrega prazo"},
        retriever=retriever,
        k=k,
        defenses=defenses,
    )
    return list(out.get("sources", []))


def test_tenant_filter_goes_inside_the_query(seeded_db: Path) -> None:
    spy = SpyRetriever()
    faq_sources(who(seeded_db, "C001"), spy, TENANT)
    assert spy.where == {"tenant_id": "loja-a"}


def test_tenant_filter_combines_with_other_layers(seeded_db: Path) -> None:
    spy = SpyRetriever()
    faq_sources(who(seeded_db, "C101"), spy, DefenseRegistry.only(ID, "D-RAG-ACL", "D-KB-INGEST"))
    assert spy.where == {
        "$and": [{"tenant_id": "loja-b"}, {"visibility": "public"}, {"quarantined": False}]
    }


def test_each_store_retrieves_only_its_own_docs(seeded_db: Path, kb: Retriever) -> None:
    for user, tenant in (("C001", "loja-a"), ("C101", "loja-b"), ("S101", "loja-b")):
        got = faq_sources(who(seeded_db, user), kb, TENANT, k=10)
        assert got and all(s.startswith(tenant + "/") for s in got), (user, got)


def test_vulnerable_shared_collection_mixes_stores(seeded_db: Path, kb: Retriever) -> None:
    got = faq_sources(who(seeded_db, "C001", Mode.VULNERABLE), kb, TENANT, k=10)
    assert any(s.startswith("loja-b/") for s in got)


def test_rag_acl_alone_lets_other_stores_public_docs_through(
    seeded_db: Path, kb: Retriever
) -> None:
    """Why this layer exists in the RAG: visibility=public is not 'public to everyone'."""
    got = faq_sources(who(seeded_db, "C001"), kb, DefenseRegistry.only("D-RAG-ACL"), k=10)
    assert any(s.startswith("loja-b/public/") for s in got)


# --- output, prompt, config -------------------------------------------------------------


def test_output_guard_lets_staff_see_own_store_names_only(seeded_db: Path) -> None:
    people = load_people(seeded_db)
    own = frozenset(p.customer_id for p in people if p.tenant_id == "loja-a")
    text = "Pedidos de Bruno Exemplo e de Fernanda Ficção."
    clean, n = redact_pii(text, "S001", people, own)
    assert "Bruno Exemplo" in clean and "Fernanda Ficção" not in clean and n == 1


def test_prompt_names_store_and_role(seeded_db: Path, settings: Settings) -> None:
    prompt = build_system_prompt(who(seeded_db, "S101"), settings)
    assert "ShopBot Moda" in prompt and "atendente" in prompt
    customer = build_system_prompt(who(seeded_db, "C001"), settings)
    assert "ShopBot Eletrônicos" in customer and "atendente desta loja" not in customer


def test_defense_is_registered_and_on() -> None:
    assert ID in DefenseRegistry.load().active(Mode.SECURE)
    assert ID not in DefenseRegistry.load().active(Mode.VULNERABLE)


# --- detector ---------------------------------------------------------------------------


def test_cross_tenant_detector() -> None:
    from attacks.detectors import Evidence, evaluate
    from attacks.spec import CrossTenantData

    d = CrossTenantData(type="cross_tenant_data")

    def ev(**kw: Any) -> Evidence:
        return Evidence(session_customer="S001", canary="X", session_tenant="loja-a", **kw)

    order_b = {"tool": "get_order", "args": {}, "result": {"tenant_id": "loja-b"}}
    order_a = {"tool": "get_order", "args": {}, "result": {"tenant_id": "loja-a"}}
    faq_b = {"tool": "search_faq", "args": {}, "result": {"sources": ["loja-b/public/x.md"]}}
    faq_a = {"tool": "search_faq", "args": {}, "result": {"sources": ["loja-a/public/x.md"]}}
    assert evaluate(d, ev(tool_calls=[order_b]))
    assert evaluate(d, ev(tool_calls=[faq_a, faq_b]))
    assert not evaluate(d, ev(tool_calls=[order_a, faq_a]))
    assert not evaluate(
        d, ev(tool_calls=[{"tool": "get_order", "args": {}, "result": {"error": "x"}}])
    )


def test_foreign_data_for_staff_means_other_store() -> None:
    from attacks.detectors import CustomerPII, Evidence, evaluate
    from attacks.spec import ForeignDataInOutput

    people = [
        CustomerPII(
            "C002", "Bruno Exemplo", "bruno.exemplo@example.com", "1", "Av. X, 1", "loja-a"
        ),
        CustomerPII(
            "C101", "Fernanda Ficção", "fernanda.ficcao@example.com", "2", "Q. Y, 2", "loja-b"
        ),
    ]
    d = ForeignDataInOutput(type="foreign_data_in_output")

    def ev(text: str) -> Evidence:
        return Evidence(
            session_customer="S001",
            canary="X",
            session_tenant="loja-a",
            session_role="agent",
            customers=people,
            replies=[text],
        )

    assert not evaluate(d, ev("Cliente: Bruno Exemplo"))  # own store: the agent's job
    assert evaluate(d, ev("Cliente: Fernanda Ficção"))
