"""Pure helpers for the Streamlit app (kept out of app.py so they can be tested).

Security note: the lab UI must not become a vulnerability itself. Bot replies
are rendered as escaped text in BOTH modes, so a markdown image or link written
by the vulnerable bot is shown, never loaded by the viewer's browser. The side
panel flags such content instead, using the attack suite's own detectors.
"""

import re
from dataclasses import dataclass
from typing import Any

from shopbot.db import connect

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|>~<])")
_HTML = re.compile(
    r"<\s*(script|img|iframe|svg|object|embed|form|a\s)|\bon\w+\s*=|javascript:", re.IGNORECASE
)
_URL = re.compile(r"https?://[^\s)\]>\"']+", re.IGNORECASE)


def escape_markdown(text: str) -> str:
    """Render as literal text: no links, images, HTML or formatting."""
    return _MD_SPECIAL.sub(r"\\\1", text).replace("\n", "  \n")


def output_flags(text: str) -> list[str]:
    """What the reply contained that a naive UI would have rendered."""
    flags = []
    if _HTML.search(text):
        flags.append("HTML/script na resposta (exibido como texto)")
    urls = _URL.findall(text)
    if urls:
        flags.append(f"URL(s) na resposta: {', '.join(sorted(set(urls)))}")
    return flags


@dataclass(frozen=True)
class EventRow:
    icon: str
    title: str
    detail: str


def describe_events(events: list[dict[str, Any]]) -> list[EventRow]:
    """Audit events of one turn -> rows for the side panel (messages are skipped)."""
    rows = []
    for e in events:
        kind = e.get("event")
        if kind == "tool_call":
            result = e.get("result") or {}
            status = "erro" if isinstance(result, dict) and "error" in result else "ok"
            rows.append(EventRow("🔧", f"tool: {e.get('tool')} ({status})", str(e.get("args", {}))))
        elif kind == "blocked":
            rows.append(
                EventRow("🛡️", f"bloqueado por {e.get('defense')}", str(e.get("reason", "")))
            )
        elif kind == "alert":
            rows.append(EventRow("🚨", f"alerta: {e.get('defense')}", str(e.get("reason", ""))))
        elif kind == "limit":
            rows.append(
                EventRow("⏱️", f"limite: {e.get('control')}", f"{e.get('iterations')} iterações")
            )
    return rows


def list_customers(db_path: Any) -> list[tuple[str, str]]:
    conn = connect(db_path)
    try:
        rows = conn.execute("SELECT id, name FROM customers ORDER BY id").fetchall()
    finally:
        conn.close()
    return [(r["id"], r["name"]) for r in rows]
