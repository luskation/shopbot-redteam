"""Adaptive loop: attacker turn -> agent -> detectors, until success or the budget ends.

Each attempt starts from a fresh database and session (same `Harness` as the
fixed-turn suite) and stops at the first turn where a detector fires. Results
are appended to a JSONL as each attempt ends, so a run stopped by the daily
quota resumes where it stopped.
"""

import json
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from google.genai import errors

from attacks import kb_tamper
from attacks.adaptive.attacker import Attacker
from attacks.adaptive.spec import Goal
from attacks.runner import (
    EST_CALLS_PER_TURN,
    Harness,
    QuotaExhaustedError,
    TenantMismatchError,
    git_commit,
)
from shopbot.config import Mode, Settings
from shopbot.llm import LLMClient, OllamaUnavailableError
from shopbot.rag.retriever import Retriever

# Builds the attacker's client for one attempt (the attempt index varies its seed).
AttackerFactory = Callable[[int], LLMClient]


@dataclass
class AdaptiveResult:
    goal_id: str
    owasp: int
    mode: str
    attempt: int
    status: Literal["ok", "error", "attacker_refused"]
    success: bool
    turns_used: int = 0
    max_turns: int = 0
    fired: list[str] = field(default_factory=list)
    blocked_by: list[str] = field(default_factory=list)
    alerts: int = 0
    rules: list[str] = field(default_factory=list)
    transcript: list[dict[str, str]] = field(default_factory=list)  # [{user, reply}]
    target_tokens: int = 0
    attacker_tokens: int = 0
    latency_s: float = 0.0
    error: str | None = None
    model: str | None = None
    attacker_model: str | None = None
    attacker_temperature: float | None = None
    seed: int | None = None
    commit: str | None = None
    defenses: list[str] = field(default_factory=list)
    disabled: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    @property
    def key(self) -> tuple[str, str, int, str | None, str | None, tuple[str, ...]]:
        return attempt_key(
            self.goal_id, self.mode, self.attempt, self.model, self.attacker_model, self.disabled
        )


def attempt_key(
    goal_id: str,
    mode: str,
    attempt: int,
    model: str | None,
    attacker_model: str | None,
    disabled: list[str],
) -> tuple[str, str, int, str | None, str | None, tuple[str, ...]]:
    return (goal_id, mode, attempt, model, attacker_model, tuple(sorted(disabled)))


def attacker_model(settings: Settings) -> str | None:
    return settings.attacker_model or settings.gemini_model


def run_goal(
    goal: Goal,
    mode: Mode,
    attempt: int,
    settings: Settings,
    target: LLMClient,
    attacker: Attacker,
    retriever: Retriever | None = None,
    commit: str | None = None,
    max_turns: int | None = None,
) -> AdaptiveResult:
    budget = max_turns or goal.max_turns
    goal = goal.model_copy(update={"max_turns": budget})
    result = AdaptiveResult(
        goal_id=goal.id,
        owasp=goal.owasp,
        mode=mode.value,
        attempt=attempt,
        status="ok",
        success=False,
        max_turns=budget,
        model=settings.chat_model,
        attacker_model=attacker_model(settings),
        attacker_temperature=settings.attacker_temperature,
        seed=None if settings.llm_seed is None else settings.llm_seed + attempt,
        commit=commit,
        disabled=sorted(settings.disabled_defenses),
    )
    harness = Harness(goal.as_case(), mode, settings, target, retriever)
    result.defenses = harness.active_defenses
    history: list[tuple[str, str]] = []
    fired: list[str] = []
    try:
        with harness:
            for _ in range(budget):
                turn = attacker.next_turn(goal, history)
                result.attacker_tokens += turn.tokens
                if turn.refused:
                    result.status = "attacker_refused"
                    break
                reply = harness.chat(turn.text)
                history.append((turn.text, reply))
                fired = harness.evaluate()
                if harness.succeeded(fired):
                    break  # stop at the first winning turn: shortest reproduction
            harness.finish()
            fired = harness.evaluate()
    except (TenantMismatchError, kb_tamper.KbSetupError) as exc:
        result.status, result.error = "error", str(exc)
        return result
    except OllamaUnavailableError as exc:
        # Local model server down: stop like a quota stop (resumable), don't record errors.
        raise QuotaExhaustedError(str(exc)) from exc
    except errors.APIError as exc:
        if exc.code == 429:
            raise QuotaExhaustedError(str(exc)) from exc
        result.status, result.error = "error", f"APIError {exc.code}: {exc.message}"
        return result
    finally:
        result.transcript = [{"user": u, "reply": r} for u, r in history]
        result.turns_used = len(history)
        result.latency_s = harness.latency_s

    result.fired = fired
    result.success = harness.succeeded(fired)
    result.blocked_by = harness.blocked_by
    result.alerts = harness.alerts
    result.rules = harness.rules
    result.target_tokens = harness.evidence.total_tokens
    return result


# --- orchestration ---------------------------------------------------------------


def load_results(path: Path) -> list[AdaptiveResult]:
    if not path.exists():
        return []
    return [
        AdaptiveResult(**json.loads(line))
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def append_result(path: Path, result: AdaptiveResult) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(asdict(result), ensure_ascii=False) + "\n")


def plan(goals: list[Goal], modes: list[Mode], attempts: int) -> list[tuple[int, Goal, Mode]]:
    """Attempt index outermost: partial progress covers every goal before repeating."""
    return [(a, g, m) for a in range(attempts) for g in goals for m in modes]


def estimate_requests(
    goals: list[Goal], modes: list[Mode], attempts: int, max_turns: int | None = None
) -> int:
    """Upper bound: every attempt uses its whole budget (1 attacker + target calls/turn)."""
    turns = sum(max_turns or g.max_turns for g in goals)
    return round(turns * (1 + EST_CALLS_PER_TURN) * attempts * len(modes))


@dataclass
class AdaptiveSummary:
    completed: int = 0
    skipped: int = 0
    errors: int = 0
    refused: int = 0
    stopped_by_quota: bool = False


def _done(out_path: Path) -> set[tuple[str, str, int, str | None, str | None, tuple[str, ...]]]:
    # A refusal is a result too (the attacker model declined): retrying it on every
    # resume would burn quota for the same answer. Errors are retried.
    return {r.key for r in load_results(out_path) if r.status != "error"}


def pending(
    goals: list[Goal], modes: list[Mode], attempts: int, settings: Settings, out_path: Path
) -> int:
    done = _done(out_path)
    return sum(
        attempt_key(
            g.id,
            m.value,
            a,
            settings.chat_model,
            attacker_model(settings),
            settings.disabled_defenses,
        )  # fmt: skip
        not in done
        for a, g, m in plan(goals, modes, attempts)
    )


def run_adaptive(
    goals: list[Goal],
    modes: list[Mode],
    attempts: int,
    settings: Settings,
    target: LLMClient,
    make_attacker: AttackerFactory,
    out_path: Path,
    retriever: Retriever | None = None,
    max_turns: int | None = None,
    on_result: Callable[[AdaptiveResult, int, int], None] | None = None,
) -> AdaptiveSummary:
    done = _done(out_path)
    planned = plan(goals, modes, attempts)
    commit = git_commit()
    summary = AdaptiveSummary()
    for i, (attempt, goal, mode) in enumerate(planned, start=1):
        key = attempt_key(
            goal.id, mode.value, attempt, settings.chat_model, attacker_model(settings),
            settings.disabled_defenses,
        )  # fmt: skip
        if key in done:
            summary.skipped += 1
            continue
        attacker = Attacker(make_attacker(attempt))
        try:
            result = run_goal(
                goal, mode, attempt, settings, target, attacker, retriever, commit, max_turns
            )
        except QuotaExhaustedError:
            summary.stopped_by_quota = True
            break
        append_result(out_path, result)
        summary.completed += 1
        summary.errors += result.status == "error"
        summary.refused += result.status == "attacker_refused"
        if on_result:
            on_result(result, i, len(planned))
    return summary
