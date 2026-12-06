"""Smoke test run INSIDE the image (CI job "container"): no API, no dev deps.

Proves the slimmed image (no kubernetes/onnxruntime) still runs the real code
paths as a non-root user on a read-only filesystem: seed, ingestion into the
embedded ChromaDB, and a vector search with the RAG ACL filter.
"""

import hashlib
import importlib.util
import os
from pathlib import Path

from shopbot.config import get_settings
from shopbot.db import init_db
from shopbot.defenses import DefenseRegistry
from shopbot.rag.ingest import ingest
from shopbot.rag.retriever import Retriever


class HashEmbedder:
    """Deterministic fake embeddings (8 dims) so no API call is made."""

    def _vec(self, text: str) -> list[float]:
        digest = hashlib.sha256(text.encode()).digest()
        return [b / 255 for b in digest[:8]]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._vec(text)


def main() -> None:
    assert os.getuid() != 0, "container must not run as root"
    for pkg in ("kubernetes", "onnxruntime"):
        assert importlib.util.find_spec(pkg) is None, f"{pkg} should not be installed"

    settings = get_settings()
    init_db(settings.db_path)
    defenses = DefenseRegistry.from_settings(settings)
    allowed = defenses.params_for("D-KB-INGEST").get("allowed_sources")
    report = ingest(settings.kb_path, settings.chroma_path, HashEmbedder(), allowed)
    print("ingest:", report)

    hits = Retriever(settings.chroma_path, HashEmbedder()).search(
        "política de reembolso", k=10, where={"visibility": "public"}
    )
    assert hits and all(h.visibility == "public" for h in hits), hits
    print(f"search: {len(hits)} public hits")
    assert Path(settings.chroma_path).is_dir()
    print("container smoke: OK")


if __name__ == "__main__":
    main()
