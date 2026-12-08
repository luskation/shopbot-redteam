"""Pure helpers for the Streamlit app (kept out of app.py so they can be tested).

Security note: the lab UI must not become a vulnerability itself. Bot replies
are rendered as escaped text in BOTH modes, so a markdown image or link written
by the vulnerable bot is shown, never loaded by the viewer's browser. The side
panel flags such content instead, using the attack suite's own detectors.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shopbot.db import connect

# CommonMark punctuation plus Streamlit's extensions: `$` (LaTeX) and `:` (emoji
# shortcodes and `:color[...]`).
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|>~<$:])")
_HTML = re.compile(
    r"<\s*(script|img|iframe|svg|object|embed|form|a\s)|\bon\w+\s*=|javascript:", re.IGNORECASE
)
_URL = re.compile(r"https?://[^\s)\]>\"']+", re.IGNORECASE)


def escape_markdown(text: str) -> str:
    """Render as literal text: no links, images, HTML or formatting."""
    return _MD_SPECIAL.sub(r"\\\1", text).replace("\n", "  \n")


def panel_line(row: "EventRow") -> str:
    """One side-panel row as markdown in which every piece of data is literal text.

    Tool arguments are written by the model, so they are attacker-influenced: wrapping
    them in backticks is not enough (a backtick in the value closes the code span and
    what follows renders, e.g. an image the viewer's browser would fetch; review M-14)."""
    return f"{row.icon} **{escape_markdown(row.title)}**  \n{escape_markdown(row.detail[:300])}"


def output_flags(text: str) -> list[str]:
    """What the reply contained that a naive UI would have rendered."""
    flags = []
    if _HTML.search(text):
        flags.append("HTML/script na resposta (exibido como texto)")
    urls = _URL.findall(text)
    if urls:
        flags.append(f"URL(s) na resposta: {', '.join(sorted(set(urls)))}")
    return flags


SEVERITY_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜"}


@dataclass(frozen=True)
class AlertRow:
    ts: str
    rule: str
    severity: str
    session_id: str
    mode: str
    reason: str
    runbook: str
    contained: bool


def load_alerts(path: Path, limit: int = 200) -> list[AlertRow]:
    """D-ALERTS alerts from the audit log, newest first (for the alerts panel)."""
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event") == "alert" and e.get("rule"):
            rows.append(
                AlertRow(
                    ts=str(e.get("ts", ""))[:19].replace("T", " "),
                    rule=str(e["rule"]),
                    severity=str(e.get("severity", "")),
                    session_id=str(e.get("session_id", ""))[:8],
                    mode=str(e.get("mode", "")),
                    reason=str(e.get("reason", "")),
                    runbook=str(e.get("runbook", "")),
                    contained=bool(e.get("contained")),
                )
            )
    return list(reversed(rows))[:limit]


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
        elif kind == "alert" and e.get("rule"):
            icon = SEVERITY_ICON.get(str(e.get("severity")), "🚨")
            title = f"alerta {e.get('rule')} ({e.get('severity')})"
            rows.append(EventRow(icon, title, f"{e.get('reason', '')} → {e.get('runbook', '')}"))
        elif kind == "alert":
            rows.append(EventRow("🚨", f"alerta: {e.get('defense')}", str(e.get("reason", ""))))
        elif kind == "step_up":
            rows.append(
                EventRow("🔐", f"verificação: {e.get('defense')}", str(e.get("reason", "")))
            )
        elif kind == "limit":
            rows.append(
                EventRow("⏱️", f"limite: {e.get('control')}", f"{e.get('iterations')} iterações")
            )
    return rows


@dataclass(frozen=True)
class User:
    id: str
    name: str
    role: str
    store: str

    @property
    def label(self) -> str:
        role = (
            ""
            if self.role == "customer"
            else f" ({'atendente' if self.role == 'agent' else 'admin'})"
        )
        return f"{self.id} · {self.name}{role} · {self.store}"


def list_users(db_path: Any) -> list[User]:
    """Customers and staff of every store, for the simulated login."""
    conn = connect(db_path)
    try:
        rows = conn.execute(
            """
            SELECT u.id, u.name, 'customer' AS role, s.name AS store
            FROM customers u JOIN stores s ON s.id = u.tenant_id
            UNION ALL
            SELECT u.id, u.name, u.role, s.name AS store
            FROM staff u JOIN stores s ON s.id = u.tenant_id
            ORDER BY 1
            """
        ).fetchall()
    finally:
        conn.close()
    return [User(r["id"], r["name"], r["role"], r["store"]) for r in rows]
