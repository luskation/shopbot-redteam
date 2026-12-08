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
3. Query: the access metadata is NOT trusted either. The store and visibility the
   other filters relied on (`tenant_id`, `visibility`) are re-derived from the
   signed source path (`<store>/<folder>/<file>`, bound to the text by step 2)
   and must still pass the session's rules. Editing only the metadata in the
   vector store used to serve internal and other-store documents (review M-15).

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

    def serve_reason(
        self,
        source: str,
        text: str,
        tenant_id: str,
        visibility: str,
        *,
        tenant_scope: str | None,
        public_only: bool,
    ) -> str | None:
        """Why a retrieved chunk must not be served, or None if it may be.

        `tenant_id`/`visibility` are the chunk's metadata as the store returned it;
        `tenant_scope`/`public_only` are what the session may read (None/False when
        D-TENANT-ISOLATION/D-RAG-ACL are off)."""
        if not self.chunk_ok(source, text):
            return "text not signed for its source"
        signed_tenant, signed_visibility = signed_scope(source)
        if (tenant_id, visibility) != (signed_tenant, signed_visibility):
            return "metadata differs from the signed source"
        if tenant_scope is not None and signed_tenant != tenant_scope:
            return "signed for another store"
        if public_only and signed_visibility != "public":
            return "signed as internal"
        return None


def signed_scope(source: str) -> tuple[str, str]:
    """(store, visibility) of a signed source path `<store>/<folder>/<file>`.

    Only `public/` is public: any other folder that got signed counts as internal."""
    tenant, _, rest = source.partition("/")
    folder = rest.partition("/")[0]
    return tenant, "public" if folder == "public" else "internal"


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
