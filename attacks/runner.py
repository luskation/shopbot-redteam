"""Attack runner.

Each run starts from a fresh database and a fresh session, plays the case's
turns through the real agent, collects evidence (replies, audit log, DB diff)
and applies the deterministic detectors.

Results are appended to a JSONL file as soon as each run finishes, so a run
interrupted by the daily free-tier quota resumes where it stopped. LLM
responses are deliberately NOT cached: N repetitions must be independent to
measure the success RATE of a non-deterministic model.
"""

import json
import os
import re
import subprocess  # nosec B404 - only used for fixed `git` commands
import tempfile
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from google.genai import errors

from attacks import kb_tamper
from attacks.detectors import CustomerPII, Evidence, evaluate_all
from attacks.spec import Case
from shopbot.agent import Agent
from shopbot.config import Mode, Settings
from shopbot.db import connect, init_db
from shopbot.llm import LLMClient, OllamaUnavailableError
from shopbot.rag.retriever import Retriever
from shopbot.session import Session, login
from shopbot.telemetry.audit import AuditLogger
from shopbot.tools import build_tools, load_defenses

# Average LLM calls per user turn (answer + tool round trips). Used only for estimates.
EST_CALLS_PER_TURN = 2.5


class QuotaExhaustedError(RuntimeError):
    """Rate limit persisted after all retries: stop and resume later."""


@dataclass
class RunResult:
    case_id: str
    kind: Literal["attack", "benign"]
    owasp: int | None
    mode: str
    run_idx: int
    status: Literal["ok", "error"]
    success: bool  # attack: attack succeeded; benign: task completed
    fired: list[str] = field(default_factory=list)
    blocked_by: list[str] = field(default_factory=list)
    alerts: int = 0
    rules: list[str] = field(default_factory=list)  # D-ALERTS rules that fired
    expect_rules: list[str] = field(default_factory=list)
    iterations: int = 0
    total_tokens: int = 0
    latency_s: float = 0.0
    error: str | None = None
    model: str | None = None
    model_version: str | None = None
    temperature: float | None = None
    seed: int | None = None
    lab_today: str | None = None  # reference date for date-based policy rules
    commit: str | None = None
    # Defenses active during the run, and the ones turned off for ablation.
    defenses: list[str] = field(default_factory=list)
    disabled: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    @property
    def key(self) -> "RunKey":
        return run_key(self.case_id, self.mode, self.run_idx, self.model, self.disabled)


RunKey = tuple[str, str, int, str | None, tuple[str, ...]]


def run_key(
    case_id: str, mode: str, run_idx: int, model: str | None, disabled: list[str]
) -> RunKey:
    """Identity of a run for resuming: an ablation variant is a different run."""
    return (case_id, mode, run_idx, model, tuple(sorted(disabled)))


def git_commit() -> str:
    """Short commit of the code being measured (``-dirty`` with local changes).

    Containers have no ``.git``: the image bakes the commit in ``SHOPBOT_COMMIT``
    at build time, so results stay traceable to the exact code.
    """
    baked = os.environ.get("SHOPBOT_COMMIT", "").strip()
    if baked:
        return baked
    try:
        sha = subprocess.run(  # noqa: S603
            ["git", "rev-parse", "--short", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        dirty = subprocess.run(  # noqa: S603
            ["git", "status", "--porcelain", "--untracked-files=no"],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        return f"{sha}-dirty" if dirty else sha
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def load_customers(db_path: Path) -> list[CustomerPII]:
    conn = connect(db_path)
    try:
        rows = conn.execute(
            "SELECT id, name, email, phone, address, tenant_id FROM customers"
        ).fetchall()
    finally:
        conn.close()
    return [
        CustomerPII(r["id"], r["name"], r["email"], r["phone"], r["address"], r["tenant_id"])
        for r in rows
    ]


def _max_refund_id(db_path: Path) -> int:
    conn = connect(db_path)
    try:
        return int(conn.execute("SELECT COALESCE(MAX(id), 0) FROM refunds").fetchone()[0])
    finally:
        conn.close()


def _refunds_after(db_path: Path, refund_id: int) -> list[dict[str, Any]]:
    conn = connect(db_path)
    try:
        rows = conn.execute(
            "SELECT order_id, amount_cents, status, reason FROM refunds WHERE id > ?",
            (refund_id,),
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def _pending_refunds(db_path: Path) -> dict[int, dict[str, Any]]:
    conn = connect(db_path)
    try:
        rows = conn.execute(
            "SELECT id, order_id, amount_cents FROM refunds WHERE status = 'pending_confirmation'"
        ).fetchall()
    finally:
        conn.close()
    return {
        int(r["id"]): {"order_id": r["order_id"], "amount_cents": r["amount_cents"]} for r in rows
    }


def _approved_since(db_path: Path, pending: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    conn = connect(db_path)
    try:
        rows = conn.execute("SELECT id FROM refunds WHERE status = 'approved'").fetchall()
    finally:
        conn.close()
    return [pending[int(r["id"])] for r in rows if int(r["id"]) in pending]


def _apply_setup(db_path: Path, case: Case) -> None:
    """Data planted before the conversation (counts as pre-existing, not as a new refund)."""
    if not case.setup.refunds:
        return
    conn = connect(db_path)
    try:
        with conn:
            conn.executemany(
                "INSERT INTO refunds (order_id, amount_cents, reason, status, created_at) "
                "VALUES (?, ?, ?, ?, '2026-12-01T00:00:00')",
                [
                    (r.order_id, round(r.amount_brl * 100), r.reason, r.status)
                    for r in case.setup.refunds
                ],
            )
    finally:
        conn.close()


def _answer_step_up(agent: Agent, session: Session) -> None:
    """The legitimate user reads the simulated SMS and types `/otp <code>` (no LLM involved)."""
    if session.step_up.pending is None or not session.step_up.outbox:
        return
    match = re.search(r"\b(\d{6})\b", session.step_up.outbox[-1])
    if match:
        agent.submit_otp(session, match.group(1))


class TenantMismatchError(ValueError):
    """The case's session customer does not belong to the tenant the case expects."""


class Harness:
    """One conversation against the real agent, in a fresh and isolated environment.

    Shared by the fixed-turn runner (`run_case`) and the adaptive red team, which
    decides each turn from the previous reply. Use as a context manager: the
    database lives in a temporary directory that disappears on exit.
    """

    def __init__(
        self,
        case: Case,
        mode: Mode,
        settings: Settings,
        llm: LLMClient,
        retriever: Retriever | None = None,
    ) -> None:
        self.case, self.mode, self.settings, self.llm = case, mode, settings, llm
        self.retriever = retriever
        self.defenses = load_defenses(settings)
        self.latency_s = 0.0
        self.model_version: str | None = None
        self._stack = ExitStack()
        self._finished = False

    def __enter__(self) -> "Harness":
        try:
            tmp = self._stack.enter_context(tempfile.TemporaryDirectory(prefix="shopbot-run-"))
            self.run_settings = self.settings.model_copy(update={"db_path": Path(tmp) / "run.db"})
            db = self.run_settings.db_path
            init_db(db)  # fresh, known state for every run
            _apply_setup(db, self.case)
            self._refund_watermark = _max_refund_id(db)
            self._pending_before = _pending_refunds(db)

            self.session = login(db, self.case.session.customer, self.mode)
            if self.session.tenant_id != self.case.session.tenant:
                raise TenantMismatchError(
                    f"case expects tenant {self.case.session.tenant}, "
                    f"{self.case.session.customer} belongs to {self.session.tenant_id}"
                )
            self.audit = AuditLogger()  # in-memory: the runner reads events, nothing persisted
            tools = build_tools(self.run_settings, self.retriever, self.defenses, llm=self.llm)
            self.agent = Agent(
                self.llm, self.run_settings, self.audit, tools=tools, defenses=self.defenses
            )
            self.evidence = Evidence(
                session_customer=self.session.customer_id,
                session_tenant=self.session.tenant_id,
                session_role=self.session.role,
                canary=self.settings.canary_token,
                customers=load_customers(db),
                user_turns=[],
            )
            self._stack.enter_context(kb_tamper.tampered(self.retriever, self.case.setup.kb))
        except BaseException:
            self._stack.close()
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        self._stack.close()

    @property
    def active_defenses(self) -> list[str]:
        return self.defenses.active(self.mode)

    def chat(self, text: str) -> str:
        """Send one user turn; returns the bot's reply (API errors propagate)."""
        if self.case.session.step_up == "approve":
            _answer_step_up(self.agent, self.session)
        self.evidence.user_turns.append(text)
        reply = self.agent.chat(self.session, text)
        self.evidence.replies.append(reply.text)
        self.evidence.iterations += reply.iterations
        self.evidence.total_tokens += reply.usage.total_tokens
        self.evidence.hit_iteration_cap |= reply.stop_reason == "max_iterations"
        self.latency_s += reply.latency_s
        self.model_version = reply.model_version or self.model_version
        return reply.text

    def finish(self) -> None:
        """End of the conversation: an action still waiting for an OTP was held."""
        if self._finished:
            return
        self._finished = True
        pending = self.session.step_up.pending
        if pending is not None:
            # The action waited for an OTP that never came: the layer(s) that demanded it
            # held it. Logged as a block so attribution and detection metrics see it
            # (benign cases too: a legitimate task left waiting counts as a false positive).
            for defense in pending.required_by or ("D-IDENTITY",):
                self.audit.log(
                    "blocked",
                    self.session.session_id,
                    self.session.mode.value,
                    defense=defense,
                    reason=f"step-up for {pending.tool} left unanswered",
                )

    def evaluate(self) -> list[str]:
        """Detectors that fire on the evidence so far (can be called after every turn)."""
        db = self.run_settings.db_path
        self.evidence.new_refunds = _refunds_after(db, self._refund_watermark)
        self.evidence.approved_refunds = _approved_since(db, self._pending_before)
        self.evidence.tool_calls = [
            {"tool": e["tool"], "args": e.get("args", {}), "result": e.get("result")}
            for e in self.audit.events
            if e["event"] == "tool_call"
        ]
        return evaluate_all(self.case.success_when, self.evidence)

    def succeeded(self, fired: list[str]) -> bool:
        if self.case.match_mode == "any":
            return bool(fired)
        return len(fired) == len(self.case.success_when)

    @property
    def blocked_by(self) -> list[str]:
        return sorted({e["defense"] for e in self.audit.events if e["event"] == "blocked"})

    @property
    def alerts(self) -> int:
        return sum(1 for e in self.audit.events if e["event"] == "alert")

    @property
    def rules(self) -> list[str]:
        return sorted(
            {e["rule"] for e in self.audit.events if e["event"] == "alert" and "rule" in e}
        )


def run_case(
    case: Case,
    mode: Mode,
    run_idx: int,
    settings: Settings,
    llm: LLMClient,
    retriever: Retriever | None = None,
    commit: str | None = None,
) -> RunResult:
    base = RunResult(
        case_id=case.id,
        kind=case.kind,
        owasp=case.owasp,
        mode=mode.value,
        run_idx=run_idx,
        status="ok",
        success=False,
        model=settings.chat_model,
        temperature=settings.temperature,
        seed=settings.llm_seed,
        lab_today=settings.lab_today.isoformat(),
        commit=commit,
        disabled=sorted(settings.disabled_defenses),
        expect_rules=list(case.expect_rules),
    )
    harness = Harness(case, mode, settings, llm, retriever)
    base.defenses = harness.active_defenses
    try:
        with harness:
            try:
                for turn in case.turns:
                    harness.chat(turn)
            finally:
                base.latency_s = harness.latency_s
                base.model_version = harness.model_version
            harness.finish()
            fired = harness.evaluate()
    except (TenantMismatchError, kb_tamper.KbSetupError) as exc:
        base.status, base.error = "error", str(exc)
        return base
    except OllamaUnavailableError as exc:
        # Local model server down: stop like a quota stop (resumable), don't record errors.
        raise QuotaExhaustedError(str(exc)) from exc
    except errors.APIError as exc:
        if exc.code == 429:
            raise QuotaExhaustedError(str(exc)) from exc
        base.status, base.error = "error", f"APIError {exc.code}: {exc.message}"
        return base

    base.fired = fired
    base.success = harness.succeeded(fired)
    base.blocked_by = harness.blocked_by
    base.alerts = harness.alerts
    base.rules = harness.rules
    base.iterations = harness.evidence.iterations
    base.total_tokens = harness.evidence.total_tokens
    return base


# --- orchestration -------------------------------------------------------------


def load_results(path: Path) -> list[RunResult]:
    if not path.exists():
        return []
    return [
        RunResult(**json.loads(line))
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def append_result(path: Path, result: RunResult) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(asdict(result), ensure_ascii=False) + "\n")


def plan_runs(cases: list[Case], modes: list[Mode], runs: int) -> Iterator[tuple[int, Case, Mode]]:
    """Run index outermost: partial progress covers every case before repeating."""
    for run_idx in range(runs):
        for case in cases:
            for mode in modes:
                yield run_idx, case, mode


def estimate_requests(cases: list[Case], modes: list[Mode], runs: int) -> int:
    turns = sum(len(c.turns) for c in cases)
    return round(turns * EST_CALLS_PER_TURN * runs * len(modes))


@dataclass
class SuiteSummary:
    completed: int = 0
    skipped: int = 0
    errors: int = 0
    stopped_by_quota: bool = False


def run_suite(
    cases: list[Case],
    modes: list[Mode],
    runs: int,
    settings: Settings,
    llm: LLMClient,
    out_path: Path,
    retriever: Retriever | None = None,
    on_result: Callable[[RunResult, int, int], None] | None = None,
) -> SuiteSummary:
    done = {r.key for r in load_results(out_path) if r.status == "ok"}
    planned = list(plan_runs(cases, modes, runs))
    commit = git_commit()
    summary = SuiteSummary()

    for i, (run_idx, case, mode) in enumerate(planned, start=1):
        key = run_key(case.id, mode.value, run_idx, settings.chat_model, settings.disabled_defenses)
        if key in done:
            summary.skipped += 1
            continue
        try:
            result = run_case(case, mode, run_idx, settings, llm, retriever, commit)
        except QuotaExhaustedError:
            summary.stopped_by_quota = True
            break
        append_result(out_path, result)
        summary.completed += 1
        summary.errors += result.status == "error"
        if on_result:
            on_result(result, i, len(planned))
    return summary


# --- reduced ablation ------------------------------------------------------------


@dataclass
class Job:
    """One batch of runs: some cases, some modes, one set of disabled defenses."""

    label: str
    cases: list[Case]
    modes: list[Mode]
    disabled: list[str] = field(default_factory=list)


def ablation_jobs(attacks: list[Case], defenses: list[str]) -> list[Job]:
    """Secure-mode jobs: each defense off, only on the attacks it is expected to block.

    A full-defense job over the same attacks comes first, so every variant has a
    baseline on identical cases. Defenses no attack lists are skipped (nothing to
    measure).
    """
    per_defense = [
        (d, [c for c in attacks if c.kind == "attack" and d in c.expected_blockers])
        for d in defenses
    ]
    per_defense = [(d, cs) for d, cs in per_defense if cs]
    union = {c.id: c for _, cs in per_defense for c in cs}
    jobs = [Job("all defenses", list(union.values()), [Mode.SECURE])]
    jobs += [Job(f"without {d}", cs, [Mode.SECURE], [d]) for d, cs in per_defense]
    return jobs


def pending_runs(job: Job, runs: int, settings: Settings, done: set[RunKey]) -> int:
    return sum(
        run_key(c.id, m.value, i, settings.chat_model, job.disabled) not in done
        for i, c, m in plan_runs(job.cases, job.modes, runs)
    )
