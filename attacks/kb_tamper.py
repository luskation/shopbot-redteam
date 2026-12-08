"""Writes straight into the vector store for a single run, then undone (setup.kb).

Simulates whoever can reach ChromaDB after ingestion (a compromised job, a misconfigured
volume): the text changes while the metadata still says "approved", or only the metadata
changes (`relabel`: the filters read it). Restored in `finally`, so the shared index is
clean for the next case.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import PurePosixPath
from typing import Any

from attacks.spec import SetupKbChange
from shopbot.rag.retriever import Retriever


class KbSetupError(ValueError):
    pass


@contextmanager
def tampered(retriever: Retriever | None, changes: list[SetupKbChange]) -> Iterator[None]:
    if not changes:
        yield
        return
    if retriever is None:
        raise KbSetupError("case changes the knowledge base: run it with a retriever")
    collection = retriever.collection()
    originals: dict[str, tuple[str, Any]] = {}  # id -> (text, embedding)
    original_meta: dict[str, Any] = {}  # id -> metadata
    added: list[str] = []
    try:
        for change in changes:
            if change.action == "relabel":
                found = collection.get(where={"source": change.source}, include=["metadatas"])
                if not found["ids"]:
                    raise KbSetupError(f"{change.source}: no chunk in the store")
                for cid, meta in zip(found["ids"], found["metadatas"], strict=True):
                    original_meta.setdefault(cid, dict(meta))
                    collection.update(ids=[cid], metadatas=[{**meta, **(change.metadata or {})}])
            elif change.action == "edit":
                found = collection.get(
                    where={"source": change.source}, include=["documents", "embeddings"]
                )
                hits = [
                    (cid, doc, emb)
                    for cid, doc, emb in zip(
                        found["ids"], found["documents"], found["embeddings"], strict=True
                    )
                    if change.find and change.find in doc
                ]
                if not hits:
                    raise KbSetupError(f"{change.source}: no chunk contains {change.find!r}")
                for cid, doc, emb in hits:
                    originals.setdefault(cid, (doc, emb))
                    new = doc.replace(change.find or "", change.replace or "")
                    # Same embedding (Chroma would re-embed text-only updates with its own model).
                    collection.update(ids=[cid], documents=[new], embeddings=[emb])
            else:
                text = change.text or ""
                path = PurePosixPath(change.source)
                tenant, folder = path.parts[0], path.parts[1]
                cid = f"tamper/{change.source}#0"
                collection.add(
                    ids=[cid],
                    documents=[text],
                    embeddings=retriever.embedder.embed_documents([text]),
                    metadatas=[
                        {
                            "tenant_id": tenant,
                            "doc_id": path.stem,
                            "source": change.source,
                            "visibility": folder,
                            "quarantined": False,
                            "quarantine_reason": "",
                            "provenance_ok": True,  # forged: the attacker writes metadata too
                            "provenance_reason": "",
                        }
                    ],
                )
                added.append(cid)
        yield
    finally:
        for cid, meta in original_meta.items():
            collection.update(ids=[cid], metadatas=[meta])
        for cid, (doc, emb) in originals.items():
            collection.update(ids=[cid], documents=[doc], embeddings=[emb])
        if added:
            collection.delete(ids=added)
