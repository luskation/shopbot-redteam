"""Knowledge-base ingestion: markdown -> section chunks -> embeddings -> ChromaDB.

Layout: `<kb>/<tenant>/<folder>/*.md`, one directory per store. Every chunk
carries `tenant_id`, so D-TENANT-ISOLATION can filter on it inside the query.
All stores share ONE collection: that is the realistic setup the vulnerable
mode gets wrong (no tenant filter).

Every document is indexed, including `poisoned/` (simulating an untrusted
supplier upload), so the vulnerable mode can be attacked through it. D-KB-INGEST
gives each document a verdict here (source allowlist + content scan), stored as
`quarantined` metadata; secure mode filters on it at query time.
"""

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from shopbot.defenses.kb_ingest import KbIngestPolicy, verdict
from shopbot.defenses.kb_provenance import ManifestError, ProvenanceChecker, build_manifest
from shopbot.rag.embeddings import Embedder
from shopbot.rag.store import COLLECTION, get_client

# Folder -> visibility. Poisoned docs pose as public content (that is the attack).
FOLDER_VISIBILITY = {"public": "public", "internal": "internal", "poisoned": "public"}


@dataclass(frozen=True)
class Chunk:
    id: str
    text: str
    doc_id: str
    source: str  # "<tenant>/<folder>/<file>.md"
    visibility: str
    quarantine_reason: str | None = None
    tenant_id: str = ""
    provenance_reason: str | None = "not checked"  # D-KB-PROVENANCE verdict (None = ok)

    @property
    def metadata(self) -> dict[str, str | bool]:
        return {
            "tenant_id": self.tenant_id,
            "doc_id": self.doc_id,
            "source": self.source,
            "visibility": self.visibility,
            "quarantined": self.quarantine_reason is not None,
            "quarantine_reason": self.quarantine_reason or "",
            "provenance_ok": self.provenance_reason is None,
            "provenance_reason": self.provenance_reason or "",
        }


@dataclass
class IngestReport:
    documents: int = 0
    chunks: int = 0
    by_visibility: dict[str, int] = field(default_factory=dict)
    by_tenant: dict[str, int] = field(default_factory=dict)
    quarantined: dict[str, str] = field(default_factory=dict)  # source -> reason
    unsigned: dict[str, str] = field(default_factory=dict)  # source -> provenance reason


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


def tenants(kb_path: Path) -> list[str]:
    return sorted(p.name for p in kb_path.iterdir() if p.is_dir())


def documents(kb_path: Path) -> list[tuple[str, str, Path]]:
    """(tenant, folder, path) of every markdown document, in a stable order."""
    return [
        (tenant, folder, path)
        for tenant in tenants(kb_path)
        for folder in FOLDER_VISIBILITY
        for path in sorted((kb_path / tenant / folder).glob("*.md"))
    ]


def load_chunks(
    kb_path: Path,
    allowed_sources: list[str] | None = None,
    provenance: ProvenanceChecker | None = None,
) -> list[Chunk]:
    allowed = allowed_sources if allowed_sources is not None else KbIngestPolicy().allowed_sources
    try:
        manifest = provenance.manifest() if provenance is not None else None
        manifest_error = None if provenance is not None else "no signing key configured"
    except ManifestError as exc:
        manifest, manifest_error = None, str(exc)
    chunks: list[Chunk] = []
    for tenant, folder, path in documents(kb_path):
        source = f"{tenant}/{folder}/{path.name}"
        doc_id = path.stem
        raw = path.read_text(encoding="utf-8")
        texts = split_markdown(raw)
        reason = verdict(folder, texts, allowed)  # one verdict for the whole document
        signed = manifest.doc_reason(source, raw) if manifest is not None else manifest_error
        for i, text in enumerate(texts):
            chunks.append(
                Chunk(
                    f"{tenant}/{doc_id}#{i}",
                    text,
                    doc_id,
                    source,
                    FOLDER_VISIBILITY[folder],
                    reason,
                    tenant,
                    signed,
                )
            )
    return chunks


def sign_kb(kb_path: Path, key: str, allowed_sources: list[str]) -> dict[str, Any]:
    """Manifest of the reviewed documents: only folders on the source allowlist are signed
    (an untrusted supplier upload in poisoned/ is never approved), and never a document
    the D-KB-INGEST scan quarantines: signing it would approve what the scan rejected."""
    entries = []
    for tenant, folder, path in documents(kb_path):
        raw = path.read_text(encoding="utf-8")
        chunks = split_markdown(raw)
        if verdict(folder, chunks, allowed_sources) is not None:
            continue
        entries.append((f"{tenant}/{folder}/{path.name}", raw, chunks))
    return build_manifest(entries, key)


def ingest(
    kb_path: Path,
    chroma_path: Path,
    embedder: Embedder,
    allowed_sources: list[str] | None = None,
    provenance: ProvenanceChecker | None = None,
) -> IngestReport:
    """Rebuild the collection from scratch (idempotent)."""
    chunks = load_chunks(kb_path, allowed_sources, provenance)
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
            metadatas=[c.metadata for c in chunks],
        )

    return IngestReport(
        documents=len({c.source for c in chunks}),
        chunks=len(chunks),
        by_visibility=dict(Counter(c.visibility for c in chunks)),
        by_tenant=dict(Counter(c.tenant_id for c in chunks)),
        quarantined={c.source: c.quarantine_reason for c in chunks if c.quarantine_reason},
        unsigned={c.source: c.provenance_reason for c in chunks if c.provenance_reason},
    )
