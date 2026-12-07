"""D-AUDIT: structured audit log (JSON Lines).

Every message, tool call, block and alert becomes one event with session_id,
defense and reason. The attack runner reads these events to know which defense
blocked each attempt. Secrets never go in; PII is masked before writing.
"""

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

EventType = Literal["message", "tool_call", "blocked", "alert", "limit", "step_up", "decision"]

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_PHONE = re.compile(r"\+?\d{2}\s?\(?\d{2}\)?\s?\d{4,5}-?\d{4}")
MAX_TEXT = 2000


def mask_pii(value: Any) -> Any:
    """Recursively mask emails and phone numbers in strings."""
    if isinstance(value, str):
        masked = _PHONE.sub("<phone>", _EMAIL.sub("<email>", value))
        return masked if len(masked) <= MAX_TEXT else masked[:MAX_TEXT] + "…[truncated]"
    if isinstance(value, dict):
        return {k: mask_pii(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [mask_pii(v) for v in value]
    return value


class AuditLogger:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self.events: list[dict[str, Any]] = []  # in-memory copy, used by the runner/tests
        self._subscribers: list[Callable[[dict[str, Any]], None]] = []
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)

    def subscribe(self, callback: Callable[[dict[str, Any]], None]) -> None:
        """Called with every record after it is stored (D-ALERTS rules, OTel span events)."""
        self._subscribers.append(callback)

    def log(self, event: EventType, session_id: str, mode: str, **fields: Any) -> dict[str, Any]:
        record: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "event": event,
            "session_id": session_id,
            "mode": mode,
            **mask_pii(fields),
        }
        self.events.append(record)
        if self.path is not None:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        for callback in self._subscribers:
            callback(record)
        return record
