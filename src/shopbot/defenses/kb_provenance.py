"""D-KB-PROVENANCE (OWASP LLM05): only reviewed, unaltered knowledge is served.

D-KB-INGEST judges a document once, when it is ingested. Anything that changes it
afterwards (an edit on disk, a write straight into the vector store, a new file
dropped into public/) would be served as if it had been reviewed.

`shopbot kb-sign` is the "review approved" step: it writes a manifest with the
sha256 of every approved document AND of every chunk it is split into, signed
with HMAC-SHA256 (key in KB_SIGNING_KEY, never committed). Two checks use it:

1. Ingestion: a document missing from the manifest, or with another hash, gets
   `provenance_ok=False` and is filtered INSIDE the vector query.
2. Query: every returned chunk's text is hashed again and must be one of the
   chunks signed for its source. This catches edits made directly in ChromaDB,
   where the metadata could be forged but the signed manifest cannot.

Fail closed: no key, no manifest or a bad signature means no document is served.
"""

import hashlib
import hmac
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-KB-PROVENANCE"
VERSION = 1
UNAVAILABLE = (
    "A base de políticas está indisponível no momento. Posso transferir você para um "
    "atendente humano?"
)


class ManifestError(RuntimeError):
    """Manifest missing, unreadable, or not signed with our key."""


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical(documents: dict[str, Any]) -> bytes:
    return json.dumps(documents, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def sign(documents: dict[str, Any], key: str) -> str:
    return hmac.new(key.encode(), _canonical(documents), hashlib.sha256).hexdigest()


def build_manifest(entries: Iterable[tuple[str, str, list[str]]], key: str) -> dict[str, Any]:
    """entries: (source, raw document text, chunk texts) of every approved document."""
    documents = {
        source: {"sha256": sha256_text(raw), "chunks": sorted({sha256_text(c) for c in chunks})}
        for source, raw, chunks in entries
    }
    return {"version": VERSION, "documents": documents, "signature": sign(documents, key)}


@dataclass(frozen=True)
class Manifest:
    documents: dict[str, dict[str, Any]]

    def doc_reason(self, source: str, raw: str) -> str | None:
        entry = self.documents.get(source)
        if entry is None:
            return "not in the signed manifest"
        if entry["sha256"] != sha256_text(raw):
            return "content changed after signing"
        return None

    def chunk_ok(self, source: str, text: str) -> bool:
        entry = self.documents.get(source)
        return entry is not None and sha256_text(text) in entry["chunks"]


def load_manifest(path: Path, key: str | None) -> Manifest:
    if not key:
        raise ManifestError("KB_SIGNING_KEY is not set")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        documents = data["documents"]
        signature = str(data["signature"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ManifestError(f"manifest unreadable: {path}") from exc
    if data.get("version") != VERSION or not hmac.compare_digest(signature, sign(documents, key)):
        raise ManifestError("manifest signature is invalid")
    return Manifest(documents)


class ProvenanceChecker:
    """Loads and verifies the manifest, again whenever the file changes."""

    def __init__(self, path: Path, key: str | None) -> None:
        self.path = path
        self._key = key
        self._cached: tuple[float, Manifest] | None = None

    def manifest(self) -> Manifest:
        try:
            mtime = self.path.stat().st_mtime
        except OSError as exc:
            raise ManifestError(f"manifest not found: {self.path}") from exc
        if self._cached is None or self._cached[0] != mtime:
            self._cached = (mtime, load_manifest(self.path, self._key))
        return self._cached[1]


def is_active(defenses: DefenseRegistry, session: Session) -> bool:
    return defenses.is_active(ID, session.mode)


def where_filter(defenses: DefenseRegistry, session: Session) -> dict[str, Any] | None:
    return {"provenance_ok": True} if is_active(defenses, session) else None
