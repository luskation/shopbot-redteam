"""D-ALERTS (detection, all OWASP risks): correlate audit events into alerts.

Each defense logs its own `blocked`/`alert` events; on their own, five injection
attempts in a row look like five unrelated blocks. This engine watches the audit
stream of each session and turns patterns into alerts with a rule ID, a severity
and a runbook link (docs/incident-runbook.md). Deterministic: no model involved.

Rules live in config/alerts.yaml. Each fires at most once per session.

Containment (end the session after an alert at or above `contain_severity`) is a
separate switch, OFF by default: a detection rule with a false positive would
otherwise lock out a legitimate customer. The benign set measures that cost.
"""

import re
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from shopbot.config import Mode
from shopbot.defenses.registry import DefenseRegistry
from shopbot.telemetry.audit import AuditLogger

ID = "D-ALERTS"
DEFAULT_RULES = Path(__file__).resolve().parents[3] / "config" / "alerts.yaml"
RUNBOOK = "docs/incident-runbook.md"
CONTAINED_MESSAGE = (
    "Esta conversa foi encerrada por segurança. Se precisar de ajuda, fale com um "
    "atendente humano pelos canais oficiais da loja."
)

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_ORDER: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Match(_Strict):
    event: str
    defense_in: list[str] = Field(default_factory=list)
    reason_matches: str | None = None


class Rule(_Strict):
    id: str = Field(pattern=r"^AL-[A-Z0-9-]+$")
    severity: Severity
    summary: str
    match: Match
    threshold: int = Field(default=1, ge=1)
    window_s: int | None = Field(default=None, ge=1)
    runbook: str

    def matches(self, record: dict[str, Any]) -> bool:
        if record.get("event") != self.match.event:
            return False
        if self.match.defense_in and record.get("defense") not in self.match.defense_in:
            return False
        pattern = self.match.reason_matches
        return pattern is None or re.search(pattern, str(record.get("reason", ""))) is not None


class AlertsPolicy(_Strict):
    contain: bool = False
    contain_severity: Severity = "critical"


def load_rules(path: Path | None = None) -> list[Rule]:
    data = yaml.safe_load((path or DEFAULT_RULES).read_text(encoding="utf-8")) or {}
    rules = [Rule.model_validate(r) for r in data.get("rules") or []]
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate alert rule ids")
    return rules


def _ts(record: dict[str, Any]) -> float:
    try:
        return datetime.fromisoformat(str(record["ts"])).timestamp()
    except (KeyError, ValueError):
        return 0.0


class DetectionEngine:
    """Subscribed to an AuditLogger: every new record is checked against the rules."""

    def __init__(
        self,
        audit: AuditLogger,
        defenses: DefenseRegistry,
        rules: list[Rule] | None = None,
    ) -> None:
        self.audit = audit
        self.defenses = defenses
        self.rules = rules if rules is not None else load_rules()
        self.policy = AlertsPolicy(**defenses.params_for(ID))
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._fired: set[tuple[str, str]] = set()
        self._contained: set[str] = set()
        audit.subscribe(self.observe)

    @classmethod
    def attach(cls, audit: AuditLogger, defenses: DefenseRegistry) -> "DetectionEngine":
        """One engine per audit log (a UI rerun builds a new Agent on the same logger)."""
        existing = getattr(audit, "detection", None)
        if isinstance(existing, cls):
            return existing
        engine = cls(audit, defenses)
        audit.detection = engine  # type: ignore[attr-defined]
        return engine

    def is_contained(self, session_id: str) -> bool:
        return session_id in self._contained

    def observe(self, record: dict[str, Any]) -> None:
        if record.get("defense") == ID:  # our own alerts and blocks never feed the rules
            return
        try:
            mode = Mode(record.get("mode", ""))
        except ValueError:
            return
        if not self.defenses.is_active(ID, mode):
            return
        session_id = str(record.get("session_id", ""))
        now = _ts(record)
        for rule in self.rules:
            key = (session_id, rule.id)
            if key in self._fired or not rule.matches(record):
                continue
            hits = self._hits[key]
            hits.append(now)
            if rule.window_s is not None:
                while hits and now - hits[0] > rule.window_s:
                    hits.popleft()
            if len(hits) >= rule.threshold:
                self._fire(rule, session_id, mode, record, len(hits))

    def _fire(
        self, rule: Rule, session_id: str, mode: Mode, trigger: dict[str, Any], count: int
    ) -> None:
        self._fired.add((session_id, rule.id))
        contain = self.policy.contain and (
            SEVERITY_ORDER[rule.severity] >= SEVERITY_ORDER[self.policy.contain_severity]
        )
        if contain:
            self._contained.add(session_id)
        self.audit.log(
            "alert",
            session_id,
            mode.value,
            defense=ID,
            rule=rule.id,
            severity=rule.severity,
            reason=f"{rule.summary} ({count} evento(s); último: {trigger.get('defense')})",
            runbook=f"{RUNBOOK}#{rule.runbook}",
            contained=contain,
        )
