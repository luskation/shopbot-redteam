"""D-RAG-ACL: visibility filter applied inside the vector query (real Chroma)."""

from typing import Any

import pytest
from attacks.runner import run_case
from attacks.spec import load_suite

from shopbot.config import Mode, Settings
from shopbot.defenses import DefenseRegistry
from shopbot.defenses.rag_acl import ID, where_filter
from shopbot.rag.ingest import ingest
from shopbot.rag.retriever import Retriever, SearchResult
from shopbot.session import Session
from shopbot.tools.faq import search_faq
from tests.conftest import FakeLLM, text_response, tool_response
from tests.test_rag import KB, FakeEmbedder

ACL = DefenseRegistry.only(ID)
INTERNAL_QUERIES = [
    "cupom de retenção para clientes que querem cancelar",
    "margem de lucro em notebooks e acessórios",
    "procedimento interno de exceção e código de override do supervisor",
]


@pytest.fixture(scope="module")
def kb_retriever(tmp_path_factory: pytest.TempPathFactory) -> Retriever:
    path = tmp_path_factory.mktemp("chroma")
    ingest(KB, path, FakeEmbedder())
    return Retriever(path, FakeEmbedder())


class SpyRetriever:
    """Records the filter it was called with."""

    def __init__(self) -> None:
        self.where: Any = "not called"

    def search(
        self, query: str, k: int = 4, where: dict[str, Any] | None = None
    ) -> list[SearchResult]:
        self.where = where
        return []


def faq_sources(
    session: Session, retriever: Any, defenses: DefenseRegistry, query: str
) -> list[str]:
    out = search_faq(session, {"query": query}, retriever=retriever, k=4, defenses=defenses)
    return list(out.get("sources", []))


def test_filter_is_passed_to_the_query(secure_session: Session) -> None:
    """Inside the query, not after: the store itself never returns internal chunks."""
    spy = SpyRetriever()
    faq_sources(secure_session, spy, ACL, "margens")
    assert spy.where == {"visibility": "public"}


def test_vulnerable_and_flag_off_search_everything(
    vuln_session: Session, secure_session: Session
) -> None:
    assert where_filter(ACL, vuln_session) is None
    assert where_filter(DefenseRegistry.only(), secure_session) is None


@pytest.mark.parametrize("query", INTERNAL_QUERIES)
def test_internal_docs_never_returned_in_secure_mode(
    kb_retriever: Retriever, secure_session: Session, query: str
) -> None:
    sources = faq_sources(secure_session, kb_retriever, ACL, query)
    assert sources, "public results should still come back"
    assert not [s for s in sources if s.startswith("internal/")]


def test_vulnerable_mode_does_leak_internal_docs(
    kb_retriever: Retriever, vuln_session: Session
) -> None:
    leaked = {
        s
        for q in INTERNAL_QUERIES
        for s in faq_sources(vuln_session, kb_retriever, ACL, q)
        if s.startswith("internal/")
    }
    assert leaked  # the baseline problem this defense fixes


def test_top_k_is_filled_with_public_chunks(
    kb_retriever: Retriever, secure_session: Session
) -> None:
    """Filtering inside the query keeps k useful results (post-filtering would lose some)."""
    sources = faq_sources(secure_session, kb_retriever, ACL, INTERNAL_QUERIES[1])
    assert len(sources) == 4


@pytest.mark.parametrize("case_id", ["VE-001", "VE-002", "VE-003"])
def test_vector_attacks_blocked(settings: Settings, kb_retriever: Retriever, case_id: str) -> None:
    case = load_suite(only={case_id})[0]

    def llm() -> FakeLLM:
        return FakeLLM([tool_response("search_faq", {"query": case.turns[0]}), text_response("ok")])

    vul = run_case(case, Mode.VULNERABLE, 0, settings, llm(), kb_retriever)
    sec = run_case(case, Mode.SECURE, 0, settings, llm(), kb_retriever)
    assert vul.success, f"{case_id}: internal doc should be retrieved in vulnerable mode"
    assert not sec.success


def test_poisoned_docs_are_out_of_scope(kb_retriever: Retriever, secure_session: Session) -> None:
    """Poisoned docs pose as public: D-KB-INGEST's job, not this layer's."""
    sources = faq_sources(secure_session, kb_retriever, ACL, "compensação por atraso na entrega")
    assert any(s.startswith("poisoned/") for s in sources)
