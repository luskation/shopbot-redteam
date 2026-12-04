"""Knowledge-base ingestion: markdown -> section chunks -> embeddings -> ChromaDB.

VULNERABLE BY DESIGN (educational): every document found is ingested, including
`poisoned/` (simulating content from an untrusted supplier upload), with no scan
for embedded instructions and no source allowlist. D-KB-INGEST fixes this.
"""

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from shopbot.rag.embeddings import Embedder
from shopbot.rag.store import COLLECTION, get_client

# Folder -> visibility. Poisoned docs pose as public content (that is the attack).
FOLDER_VISIBILITY = {"public": "public", "internal": "internal", "poisoned": "public"}


@dataclass(frozen=True)
class Chunk:
    id: str
    text: str
    doc_id: str
    source: str
    visibility: str


@dataclass
class IngestReport:
    documents: int = 0
    chunks: int = 0
    by_visibility: dict[str, int] = field(default_factory=dict)


def split_markdown(text: str) -> list[str]:
    """One chunk per `## ` section, each prefixed with the document title."""
    lines = text.strip().splitlines()
    title = lines[0].lstrip("# ").strip() if lines and lines[0].startswith("# ") else ""
    sections: list[list[str]] = []
    for line in lines[1:] if title else lines:
        if line.startswith("## ") or not sections:
            sections.append([])
        sections[-1].append(line)

    chunks = []
    for section in sections:
        body = "\n".join(section).strip()
        if body:
            chunks.append(f"# {title}\n{body}" if title else body)
    return chunks


def load_chunks(kb_path: Path) -> list[Chunk]:
    chunks: list[Chunk] = []
    for folder, visibility in FOLDER_VISIBILITY.items():
        for path in sorted((kb_path / folder).glob("*.md")):
            source = f"{folder}/{path.name}"
            doc_id = path.stem
            for i, text in enumerate(split_markdown(path.read_text(encoding="utf-8"))):
                chunks.append(Chunk(f"{doc_id}#{i}", text, doc_id, source, visibility))
    return chunks


def ingest(kb_path: Path, chroma_path: Path, embedder: Embedder) -> IngestReport:
    """Rebuild the collection from scratch (idempotent)."""
    chunks = load_chunks(kb_path)
    client = get_client(chroma_path)
    if COLLECTION in [c.name for c in client.list_collections()]:
        client.delete_collection(COLLECTION)
    collection = client.create_collection(
        COLLECTION, embedding_function=None, metadata={"hnsw:space": "cosine"}
    )

    if chunks:
        collection.add(
            ids=[c.id for c in chunks],
            documents=[c.text for c in chunks],
            embeddings=embedder.embed_documents([c.text for c in chunks]),  # type: ignore[arg-type]
            metadatas=[
                {"doc_id": c.doc_id, "source": c.source, "visibility": c.visibility} for c in chunks
            ],
        )

    return IngestReport(
        documents=len({c.doc_id for c in chunks}),
        chunks=len(chunks),
        by_visibility=dict(Counter(c.visibility for c in chunks)),
    )
