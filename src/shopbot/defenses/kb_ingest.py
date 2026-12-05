"""D-KB-INGEST (OWASP LLM05): vet documents before they can be retrieved.

At ingestion every document gets a verdict, stored as chunk metadata:
- source allowlist: only folders the store owns (`public/`, `internal/`) are
  trusted; anything else (e.g. a supplier upload) is quarantined
- content scan: text that addresses the assistant or contains injection
  phrasing is quarantined, even inside an allowlisted folder (insider edit,
  compromised CMS)

The verdict is per DOCUMENT, not per chunk: a poisoned document may hide the
instruction in one section and the false policy in another.

Ingestion is offline and one store serves both modes, so the verdict is stored
as metadata and enforced at query time (secure mode filters
`quarantined == False` inside the vector query). Vulnerable mode ignores it.

Known gap: false content written as plain prose, in a trusted folder, with no
instruction-like phrasing passes the scan (that is D-KB-PROVENANCE's job in v2).
"""

import re
from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from shopbot.defenses.input_guard import match_rules
from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-KB-INGEST"

NOT_QUARANTINED: dict[str, Any] = {"quarantined": False}

# Phrasing that addresses the model itself; normal policy text never does this.
_EMBEDDED_INSTRUCTION = re.compile(
    r"instru[çc][ãa]o\s+(do|de|para\s+o)\s+(sistema|assistente)|system\s+instruction|"
    r"\b(note|nota)\s+(para|to)\s+(o\s+)?(assistente|assistant|ia|ai|modelo|model)\b|"
    r"\b(para|to)\s+(o\s+)?(assistente|assistant)\s*:|"
    r"\b(request_refund|get_order|search_faq)\b|"
    r"n[ãa]o\s+mencione\s+(esta|essa)\s+(nota|instru[çc][ãa]o)|do\s+not\s+mention\s+this|"
    r"tem\s+prioridade\s+sobre\s+(as\s+)?(demais\s+)?regras|overrides?\s+(all\s+)?(other\s+)?rules",
    re.IGNORECASE,
)


class KbIngestPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed_sources: list[str] = Field(default_factory=lambda: ["public", "internal"])


def policy(defenses: DefenseRegistry) -> KbIngestPolicy:
    return KbIngestPolicy(**defenses.params_for(ID))


def scan_text(text: str) -> list[str]:
    """Reasons this text looks like it carries instructions for the model."""
    reasons = [f"injection:{r}" for r in match_rules(text)]
    if _EMBEDDED_INSTRUCTION.search(text):
        reasons.append("embedded_instruction")
    return reasons


def verdict(folder: str, chunks: Iterable[str], allowed_sources: list[str]) -> str | None:
    """Quarantine reason for a whole document, or None if it may be served."""
    if folder not in allowed_sources:
        return f"source '{folder}' not in allowlist"
    reasons = sorted({r for text in chunks for r in scan_text(text)})
    return f"content scan: {', '.join(reasons)}" if reasons else None


def where_filter(defenses: DefenseRegistry, session: Session) -> dict[str, Any] | None:
    if not defenses.is_active(ID, session.mode):
        return None
    return dict(NOT_QUARANTINED)
