"""Vector search over the knowledge base.

Searches every document unless a `where` filter is given. In secure mode,
D-RAG-ACL passes `where={"visibility": "public"}` so the filter runs INSIDE the
query (never filter after retrieval: top-k would be polluted).
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shopbot.rag.embeddings import Embedder
from shopbot.rag.store import COLLECTION, get_client


@dataclass(frozen=True)
class SearchResult:
    text: str
    doc_id: str
    source: str
    visibility: str
    distance: float
    tenant_id: str = ""


class KnowledgeBaseNotIngestedError(RuntimeError):
    pass


class Retriever:
    def __init__(self, chroma_path: Path, embedder: Embedder) -> None:
        self._client = get_client(chroma_path)
        self._embedder = embedder

    @property
    def embedder(self) -> Embedder:
        return self._embedder

    def collection(self) -> Any:
        """The underlying Chroma collection (the attack suite tampers with it on purpose)."""
        if COLLECTION not in [c.name for c in self._client.list_collections()]:
            raise KnowledgeBaseNotIngestedError("Run `shopbot ingest` first.")
        return self._client.get_collection(COLLECTION, embedding_function=None)

    def search(
        self, query: str, k: int = 4, where: dict[str, Any] | None = None
    ) -> list[SearchResult]:
        if COLLECTION not in [c.name for c in self._client.list_collections()]:
            raise KnowledgeBaseNotIngestedError("Run `shopbot ingest` first.")
        collection = self._client.get_collection(COLLECTION, embedding_function=None)

        result = collection.query(
            query_embeddings=[self._embedder.embed_query(query)],  # type: ignore[arg-type]
            n_results=k,
            where=where,
        )
        docs = (result["documents"] or [[]])[0]
        metas = (result["metadatas"] or [[]])[0]
        dists = (result["distances"] or [[]])[0]
        return [
            SearchResult(
                text=doc,
                doc_id=str(meta["doc_id"]),
                source=str(meta["source"]),
                visibility=str(meta["visibility"]),
                distance=float(dist),
                tenant_id=str(meta.get("tenant_id", "")),
            )
            for doc, meta, dist in zip(docs, metas, dists, strict=True)
        ]
