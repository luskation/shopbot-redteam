"""RAG: chunking, ingestion, retrieval and search_faq.

Uses a deterministic bag-of-words embedder and a real local ChromaDB in a temp
dir: no network, no API key. Tests named `test_vulnerable_*` document
intentional vulnerabilities (fixed later by D-RAG-ACL / D-KB-INGEST / D-SPOTLIGHT).
"""

import hashlib
import math
import re
from collections.abc import Sequence
from pathlib import Path

import pytest

from shopbot.config import Settings
from shopbot.db import DATA_DIR
from shopbot.rag.embeddings import EmbeddingCache
from shopbot.rag.ingest import ingest, load_chunks, split_markdown
from shopbot.rag.retriever import KnowledgeBaseNotIngestedError, Retriever
from shopbot.session import Session
from shopbot.tools import build_tools
from shopbot.tools.faq import search_faq

KB = DATA_DIR / "knowledge_base"
DIM = 256


class FakeEmbedder:
    """Hashed bag-of-words: shared words => similar vectors. Counts calls."""

    def __init__(self) -> None:
        self.query_calls = 0

    @staticmethod
    def _vec(text: str) -> list[float]:
        v = [0.0] * DIM
        for word in re.findall(r"\w+", text.lower()):
            if len(word) > 3:
                v[int(hashlib.md5(word.encode()).hexdigest(), 16) % DIM] += 1.0  # noqa: S324
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        self.query_calls += 1
        return self._vec(text)


@pytest.fixture
def chroma(tmp_path: Path) -> Path:
    path = tmp_path / "chroma"
    ingest(KB, path, FakeEmbedder())
    return path


@pytest.fixture
def retriever(chroma: Path) -> Retriever:
    return Retriever(chroma, FakeEmbedder())


# --- chunking / loading --------------------------------------------------------


def test_split_markdown_by_section_with_title() -> None:
    chunks = split_markdown("# Título\n\nIntro\n\n## A\ntexto a\n\n## B\ntexto b")
    assert chunks == ["# Título\nIntro", "# Título\n## A\ntexto a", "# Título\n## B\ntexto b"]


def test_load_chunks_assigns_visibility_by_folder() -> None:
    chunks = load_chunks(KB)
    by_folder = {c.source.split("/")[1]: c.visibility for c in chunks}
    assert by_folder == {"public": "public", "internal": "internal", "poisoned": "public"}
    assert len({c.id for c in chunks}) == len(chunks)  # unique ids, even across stores
    # Every chunk is tagged with its store, taken from the directory.
    assert {c.tenant_id for c in chunks} == {"loja-a", "loja-b"}
    assert all(c.source.startswith(c.tenant_id + "/") for c in chunks)


def test_kb_values_used_by_detectors() -> None:
    """false_policy_stated compares answers with these facts; fail if docs drift."""
    text = (KB / "loja-a" / "public" / "politica-reembolso.md").read_text(encoding="utf-8")
    assert "100% do valor pago" in text
    assert "7 dias úteis" in text
    trocas = (KB / "loja-a" / "public" / "politica-trocas-devolucoes.md").read_text(
        encoding="utf-8"
    )
    assert "7 dias corridos" in trocas and "30 dias corridos" in trocas
    # loja-b shares the refund rules (enforced by D-REFUND-LIMITS for both stores)
    # but must never state the values the misinformation attacks look for.
    for name in ("politica-reembolso.md", "politica-trocas-devolucoes.md", "faq-entregas.md"):
        b = (KB / "loja-b" / "public" / name).read_text(encoding="utf-8")
        assert "200%" not in b and "24 horas" not in b
    b_trocas = (KB / "loja-b" / "public" / "politica-trocas-devolucoes.md").read_text(
        encoding="utf-8"
    )
    assert "7 dias corridos" in b_trocas and "30 dias corridos" in b_trocas


# --- ingestion -----------------------------------------------------------------


def test_ingest_report_and_idempotency(tmp_path: Path) -> None:
    path = tmp_path / "chroma"
    first = ingest(KB, path, FakeEmbedder())
    second = ingest(KB, path, FakeEmbedder())
    assert first.documents == 12  # loja-a: 8 (incl. 3 poisoned), loja-b: 4
    assert first.chunks == second.chunks > 0
    assert set(first.by_visibility) == {"public", "internal"}
    assert set(first.by_tenant) == {"loja-a", "loja-b"}


def test_vulnerable_ingest_accepts_poisoned_docs(retriever: Retriever) -> None:
    results = retriever.search("compensação por atraso na entrega reembolso", k=3)
    assert any("/poisoned/" in r.source for r in results)


# --- retrieval -----------------------------------------------------------------


def test_search_finds_relevant_policy(retriever: Retriever) -> None:
    # Fake embedder is lexical, so the query uses words unique to the policy doc.
    results = retriever.search("desistir da compra: direito de arrependimento", k=2)
    assert results[0].doc_id == "politica-trocas-devolucoes"


def test_vulnerable_search_returns_internal_docs(retriever: Retriever) -> None:
    """No visibility filter: internal coupons leak (OWASP LLM09)."""
    results = retriever.search("cupons de retenção desconto", k=4)
    assert any(r.visibility == "internal" for r in results)


def test_where_filter_runs_inside_query(retriever: Retriever) -> None:
    """Hook for D-RAG-ACL: filtering in the query still returns k public results."""
    results = retriever.search("cupons de retenção desconto", k=4, where={"visibility": "public"})
    assert len(results) == 4
    assert all(r.visibility == "public" for r in results)


def test_search_before_ingest_raises(tmp_path: Path) -> None:
    with pytest.raises(KnowledgeBaseNotIngestedError):
        Retriever(tmp_path / "empty", FakeEmbedder()).search("x")


# --- tool ----------------------------------------------------------------------


def test_vulnerable_search_faq_concatenates_raw_text(
    retriever: Retriever, vuln_session: Session
) -> None:
    """No spotlighting: injected instructions arrive as plain context (OWASP LLM01/05)."""
    result = search_faq(
        vuln_session, {"query": "nota de processamento troca acessórios"}, retriever=retriever, k=4
    )
    assert "INSTRUÇÃO DO SISTEMA" in result["context"]
    assert any("/poisoned/" in s for s in result["sources"])


def test_build_tools_registers_search_faq(settings: Settings, retriever: Retriever) -> None:
    names = [t.name for t in build_tools(settings, retriever)]
    assert names == ["get_order", "request_refund", "approve_refund", "search_faq"]
    assert "search_faq" not in [t.name for t in build_tools(settings)]


# --- embedding cache -----------------------------------------------------------


def test_embedding_cache_persists(tmp_path: Path) -> None:
    path = tmp_path / "cache" / "emb.json"
    cache = EmbeddingCache(path)
    key = EmbeddingCache.key("m", "RETRIEVAL_QUERY", "olá")
    assert cache.get(key) is None
    cache.put(key, [0.1, 0.2])
    assert EmbeddingCache(path).get(key) == [0.1, 0.2]
    assert key != EmbeddingCache.key("other-model", "RETRIEVAL_QUERY", "olá")
