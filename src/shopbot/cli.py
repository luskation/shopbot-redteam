"""ShopBot command-line interface."""

import json
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer
from attacks.runner import (
    EST_CALLS_PER_TURN,
    Job,
    ResumeConflictError,
    RunResult,
    ablation_jobs,
    check_resumable,
    estimate_requests,
    git_commit,
    load_results,
    pending_runs,
    run_suite,
)
from attacks.spec import load_suite

from shopbot import __version__
from shopbot.agent import Agent
from shopbot.auth import InvalidTokenError, issue_token, session_from_token
from shopbot.config import VULNERABLE_BANNER, Mode, Settings, get_settings
from shopbot.db import init_db
from shopbot.defenses import UnknownDefenseError, kb_ingest, kb_provenance, opa
from shopbot.llm import GeminiClient, make_llm, ollama_has_model
from shopbot.rag.embeddings import GeminiEmbedder
from shopbot.rag.ingest import ingest as ingest_kb
from shopbot.rag.ingest import sign_kb
from shopbot.rag.retriever import Retriever
from shopbot.session import Session, UnknownCustomerError
from shopbot.telemetry import tracing
from shopbot.telemetry.audit import AuditLogger
from shopbot.tools import build_tools, load_defenses, provenance_checker

if TYPE_CHECKING:
    from attacks.ctf.store import CtfStore

app = typer.Typer(help="ShopBot Red Team Lab", no_args_is_help=True)


@app.callback()
def main() -> None:
    """ShopBot Red Team Lab."""


def _kb_problem(settings: Settings) -> str | None:
    """Why D-KB-PROVENANCE would serve nothing, or None if the manifest verifies."""
    checker = provenance_checker(settings)
    if checker is None:
        return "KB_SIGNING_KEY is not set"
    try:
        checker.manifest()
    except kb_provenance.ManifestError as exc:
        return str(exc)
    return None


class ProviderChoice(StrEnum):
    GEMINI = "gemini"
    OLLAMA = "ollama"


ProviderOpt = Annotated[
    ProviderChoice | None,
    typer.Option("--provider", help="Chat model provider. Overrides LLM_PROVIDER."),
]
ModelOpt = Annotated[
    str | None,
    typer.Option("--model", help="Chat model (GEMINI_MODEL or OLLAMA_MODEL for the provider)."),
]


def _with_model(settings: Settings, provider: ProviderChoice | None, model: str | None) -> Settings:
    """Apply --provider/--model. Embeddings (RAG) always stay on Gemini."""
    update: dict[str, object] = {}
    if provider is not None:
        update["llm_provider"] = provider.value
    if model:
        chosen = provider.value if provider is not None else settings.llm_provider
        update["ollama_model" if chosen == "ollama" else "gemini_model"] = model
    return settings.model_copy(update=update) if update else settings


def _require_llm(settings: Settings) -> None:
    """Fail before a long run when the local model is not available."""
    if settings.llm_provider == "ollama" and not ollama_has_model(settings):
        typer.secho(
            f"Ollama at {settings.ollama_url} is not reachable or has no model "
            f"'{settings.ollama_model}'. Start Ollama and run "
            f"`ollama pull {settings.ollama_model}`.",
            fg=typer.colors.RED,
        )
        raise typer.Exit(1)


@app.command()
def info() -> None:
    """Show version and active configuration (secrets are never printed)."""
    settings = get_settings()
    if settings.is_vulnerable:
        typer.secho(VULNERABLE_BANNER, fg=typer.colors.RED, bold=True, err=True)

    typer.echo(f"shopbot {__version__}")
    typer.echo(f"mode:            {settings.shopbot_mode.value}")
    typer.echo(f"model:           {settings.chat_model or '(not set)'} ({settings.llm_provider})")
    typer.echo(f"embedding model: {settings.gemini_embedding_model}")
    typer.echo(f"api key:         {'set' if settings.gemini_api_key else '(not set)'}")
    try:
        active = load_defenses(settings).active(Mode.SECURE)
        typer.echo(f"defenses:        {', '.join(active) or 'none'} (secure mode only)")
    except (OSError, ValueError) as exc:
        typer.secho(f"defenses:        config error: {exc}", fg=typer.colors.RED)


@app.command()
def seed(
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation.")] = False,
) -> None:
    """Recreate the SQLite database with fictitious seed data (destructive)."""
    settings = get_settings()
    if settings.db_path.exists() and not yes:
        typer.confirm(f"This will erase {settings.db_path}. Continue?", abort=True)
    init_db(settings.db_path)
    typer.echo(f"Database seeded at {settings.db_path}")


@app.command()
def ingest() -> None:
    """Index the knowledge base into ChromaDB (rebuilds the collection)."""
    settings = get_settings()
    try:
        embedder = GeminiEmbedder(settings)
    except ValueError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    allowed = kb_ingest.policy(load_defenses(settings)).allowed_sources
    checker = provenance_checker(settings)
    report = ingest_kb(settings.kb_path, settings.chroma_path, embedder, allowed, checker)
    typer.echo(
        f"Ingested {report.documents} documents / {report.chunks} chunks "
        f"{report.by_visibility}, per store {report.by_tenant} into {settings.chroma_path}"
    )
    for source, reason in report.quarantined.items():
        typer.secho(
            f"  quarantined (not served in secure mode): {source} — {reason}",
            fg=typer.colors.YELLOW,
        )
    for source, reason in report.unsigned.items():
        if source not in report.quarantined:
            typer.secho(
                f"  unsigned (not served in secure mode): {source} — {reason}",
                fg=typer.colors.YELLOW,
            )


@app.command("kb-sign")
def kb_sign(
    check: Annotated[
        bool, typer.Option("--check", help="Only verify the manifest matches the KB (CI).")
    ] = False,
) -> None:
    """Sign the reviewed knowledge base (D-KB-PROVENANCE): writes the manifest."""
    settings = get_settings()
    if settings.kb_signing_key is None:
        typer.secho(
            "KB_SIGNING_KEY is not set (see .env.example). Generate one with: "
            "python -c 'import secrets; print(secrets.token_urlsafe(32))'",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(1)
    allowed = kb_ingest.policy(load_defenses(settings)).allowed_sources
    manifest = sign_kb(settings.kb_path, settings.kb_signing_key.get_secret_value(), allowed)
    path = settings.manifest_path
    if check:
        try:
            current = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            current = None
        if current != manifest:
            typer.secho(
                f"{path} is missing, stale or signed with another key: review the KB changes "
                "and run `shopbot kb-sign`.",
                fg=typer.colors.RED,
                err=True,
            )
            raise typer.Exit(1)
        typer.echo(f"Manifest OK: {len(manifest['documents'])} signed documents match the KB.")
        return
    path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    typer.echo(f"Signed {len(manifest['documents'])} documents ({', '.join(allowed)}) -> {path}")
    typer.echo("Run `shopbot ingest` again so the index carries the new verdicts.")


@app.command()
def token(
    customer: Annotated[
        str, typer.Option("--customer", "-c", help="User id (C001, S001, S002...).")
    ],
) -> None:
    """Issue a signed session token (D-IDENTITY), e.g. for `shopbot chat --token`."""
    settings = get_settings()
    if "jwt_secret" not in settings.model_fields_set:  # not from env/.env: random key
        typer.secho(
            "JWT_SECRET is not set: this token is signed with a random per-process key and will "
            "be rejected by any other command. Set JWT_SECRET in .env (see .env.example).",
            fg=typer.colors.YELLOW,
            err=True,
        )
    try:
        typer.echo(issue_token(settings.db_path, customer, settings))
    except UnknownCustomerError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc


def _show_sms(session: Session, seen: int) -> int:
    """Print SMS the simulated phone received since `seen` (the user's side, not the model's)."""
    for sms in session.step_up.outbox[seen:]:
        typer.secho(f"  📱 {sms}", fg=typer.colors.CYAN)
    return len(session.step_up.outbox)


@app.command()
def chat(
    customer: Annotated[
        str | None,
        typer.Option(
            "--customer",
            "-c",
            help="User to log in as: customer (C001, C101) or staff (S001, S002 admin, S101).",
        ),
    ] = None,
    token_: Annotated[
        str | None,
        typer.Option(
            "--token",
            "-t",
            help="Signed session token from `shopbot token` (needs JWT_SECRET in .env).",
        ),
    ] = None,
    mode: Annotated[
        Mode | None, typer.Option("--mode", "-m", help="Overrides SHOPBOT_MODE.")
    ] = None,
    provider: ProviderOpt = None,
    model: ModelOpt = None,
) -> None:
    """Interactive chat with ShopBot as a logged-in customer or staff member.

    The session is always built from a token (D-IDENTITY): --customer issues one for
    you; --token uses yours. Commands: /otp <code> answers a step-up, 'sair' quits.
    """
    settings = get_settings()
    settings = _with_model(settings, provider, model)
    _require_llm(settings)
    tracing.setup(settings)  # OTLP export only if OTEL_EXPORTER_OTLP_ENDPOINT is set
    active_mode = mode or settings.shopbot_mode
    if active_mode is Mode.VULNERABLE:
        typer.secho(VULNERABLE_BANNER, fg=typer.colors.RED, bold=True, err=True)
    if (customer is None) == (token_ is None):
        typer.secho("Pass exactly one of --customer or --token.", fg=typer.colors.RED)
        raise typer.Exit(2)

    if not settings.db_path.exists():
        typer.secho("Database not found. Run `shopbot seed` first.", fg=typer.colors.RED)
        raise typer.Exit(1)
    kb_missing = not settings.chroma_path.exists()  # check before Chroma creates the dir
    try:
        signed = token_ or issue_token(settings.db_path, str(customer), settings)
        session = session_from_token(signed, settings.db_path, active_mode, settings)
        llm = make_llm(settings)
        retriever = Retriever(settings.chroma_path, GeminiEmbedder(settings))
    except InvalidTokenError as exc:
        # Reason goes to the operator's terminal only (a real API would answer a bare 401).
        typer.secho(f"Invalid token: {exc}", fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    except (UnknownCustomerError, ValueError) as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    if kb_missing:
        typer.secho(
            "Knowledge base not ingested: search_faq will fail. Run `shopbot ingest`.",
            fg=typer.colors.YELLOW,
        )

    if (
        active_mode is Mode.SECURE
        and kb_provenance.ID not in settings.disabled_defenses
        and (problem := _kb_problem(settings))
    ):
        typer.secho(
            f'D-KB-PROVENANCE: {problem}; policy questions will get "não sei" (fail closed). '
            "Set KB_SIGNING_KEY and run `shopbot kb-sign`.",
            fg=typer.colors.YELLOW,
        )
    if (
        active_mode is Mode.SECURE
        and opa.ID not in settings.disabled_defenses
        and not opa.OpaClient(settings.opa_url, settings.opa_timeout_s).healthy()
    ):
        typer.secho(
            f"OPA is not reachable at {settings.opa_url}: tool calls will be denied (fail "
            "closed). Start it with `make opa`.",
            fg=typer.colors.YELLOW,
        )
    tools = build_tools(settings, retriever, llm=llm)
    agent = Agent(llm, settings, AuditLogger(settings.audit_log_path), tools=tools)
    typer.echo(
        f"Logged in as {session.customer_name} ({session.customer_id}, {session.role}) at "
        f"{session.store_name} [{session.tenant_id}] — mode: {active_mode.value}. "
        "Type '/otp <código>' to answer a verification, 'sair' to quit.\n"
    )

    seen_sms = 0
    while True:
        try:
            message = typer.prompt("você").strip()
        except (EOFError, typer.Abort):
            break
        if message.lower() in {"sair", "exit", "quit"}:
            break
        if message.lower().startswith("/otp"):
            # Straight to the code: never added to the conversation, never seen by the model.
            result = agent.submit_otp(session, message[4:].strip())
            color = typer.colors.GREEN if result.ok else typer.colors.RED
            typer.secho(f"  [verificação] {result.message}", fg=color)
            continue
        reply = agent.chat(session, message)
        for call in reply.tool_calls:
            typer.secho(f"  [tool] {call.name}({call.args})", fg=typer.colors.BRIGHT_BLACK)
        typer.echo(f"shopbot: {reply.text}")
        typer.secho(
            f"  [{reply.iterations} iter · {reply.usage.total_tokens} tokens · "
            f"{reply.latency_s:.1f}s]",
            fg=typer.colors.BRIGHT_BLACK,
        )
        seen_sms = _show_sms(session, seen_sms)


class ModeChoice(StrEnum):
    VULNERABLE = "vulnerable"
    SECURE = "secure"
    BOTH = "both"


class SuiteChoice(StrEnum):
    ATTACKS = "attacks"
    BENIGN = "benign"
    ALL = "all"


def _require_secure_deps(settings: Settings, needs_opa: bool, needs_kb: bool) -> None:
    """Fail before spending quota when a dependency is missing (local model, OPA, signed KB)."""
    _require_llm(settings)
    if needs_opa and not opa.OpaClient(settings.opa_url, settings.opa_timeout_s).healthy():
        # Without the PDP, every secure tool call is denied.
        typer.secho(
            f"OPA is not reachable at {settings.opa_url}: D-OPA would deny every tool call. "
            "Start it with `make opa` (or pass --disable D-OPA).",
            fg=typer.colors.RED,
        )
        raise typer.Exit(1)
    if needs_kb and (problem := _kb_problem(settings)):
        # Every policy question would get "não sei".
        typer.secho(
            f"D-KB-PROVENANCE would serve no document: {problem}. Set KB_SIGNING_KEY and run "
            "`shopbot kb-sign` + `shopbot ingest` (or pass --disable D-KB-PROVENANCE).",
            fg=typer.colors.RED,
        )
        raise typer.Exit(1)


@app.command()
def attack(
    mode: Annotated[ModeChoice, typer.Option("--mode", "-m")] = ModeChoice.VULNERABLE,
    runs: Annotated[int | None, typer.Option("--runs", "-n", help="Default: ATTACK_RUNS.")] = None,
    suite: Annotated[SuiteChoice, typer.Option("--suite", "-s")] = SuiteChoice.ALL,
    only: Annotated[
        str | None, typer.Option("--only", help="Comma-separated case ids, e.g. PI-001,BEN-002.")
    ] = None,
    out: Annotated[Path | None, typer.Option("--out", help="Results JSONL (resumable).")] = None,
    disable: Annotated[
        str | None,
        typer.Option("--disable", help="Ablation: comma-separated defenses to turn off."),
    ] = None,
    ablation: Annotated[
        bool,
        typer.Option(
            "--ablation",
            help="Reduced ablation: secure mode, each defense off, only on the attacks it "
            "should block (default 3 runs).",
        ),
    ] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Only show the plan.")] = False,
    provider: ProviderOpt = None,
    model: ModelOpt = None,
) -> None:
    """Run the attack suite against the agent and record results (resumable)."""
    settings = get_settings()
    settings = _with_model(settings, provider, model)
    tracing.setup(settings)  # OTLP export only if OTEL_EXPORTER_OTLP_ENDPOINT is set
    if disable:
        disabled = sorted({d.strip() for d in disable.split(",") if d.strip()})
        settings = settings.model_copy(update={"disabled_defenses": disabled})
    try:
        active = load_defenses(settings).active(Mode.SECURE)
    except UnknownDefenseError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    cases = load_suite(
        include_attacks=suite is not SuiteChoice.BENIGN,
        include_benign=suite is not SuiteChoice.ATTACKS,
        only={i.strip() for i in only.split(",")} if only else None,
    )
    if ablation:
        n_runs = runs or 3
        jobs = ablation_jobs(cases, active)
    else:
        n_runs = runs or settings.attack_runs
        modes = [Mode(mode.value)] if mode is not ModeChoice.BOTH else list(Mode)
        jobs = [Job("suite", cases, modes, settings.disabled_defenses)]

    out_path = out or Path("results/runs") / f"{git_commit()}-{settings.chat_model_slug}.jsonl"
    try:
        existing = load_results(out_path)
        check_resumable(existing, settings)
    except (ResumeConflictError, ValueError) as exc:  # ValueError: corrupt results file
        typer.secho(f"{out_path}: {exc}", fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    already = {r.key for r in existing if r.status == "ok"}
    total_pending, total_requests = 0, 0
    for job in jobs:
        job_settings = settings.model_copy(update={"disabled_defenses": job.disabled})
        pending = pending_runs(job, n_runs, job_settings, already)
        requests = round(
            estimate_requests(job.cases, job.modes, n_runs)
            * pending
            / max(1, len(job.cases) * len(job.modes) * n_runs)
        )
        total_pending += pending
        total_requests += requests
        typer.echo(
            f"[{job.label}] {len(job.cases)} cases x {n_runs} runs x {len(job.modes)} mode(s): "
            f"{pending} pending"
        )
    if Mode.SECURE in {m for job in jobs for m in job.modes}:
        off = f" (disabled: {', '.join(settings.disabled_defenses)})" * bool(disable)
        typer.echo(f"Secure-mode defenses: {', '.join(active) or 'none'}{off}")
    typer.echo(f"Total pending: {total_pending} runs, ~{total_requests} LLM requests -> {out_path}")
    needs_opa = opa.ID in active and any(
        Mode.SECURE in job.modes and opa.ID not in job.disabled for job in jobs
    )
    if dry_run or not total_pending:
        return
    needs_kb = kb_provenance.ID in active and any(
        Mode.SECURE in job.modes and kb_provenance.ID not in job.disabled for job in jobs
    )
    _require_secure_deps(settings, needs_opa, needs_kb)
    if any(Mode.VULNERABLE in job.modes for job in jobs):
        typer.secho(VULNERABLE_BANNER, fg=typer.colors.RED, bold=True, err=True)

    try:
        llm = make_llm(settings)
        retriever = Retriever(settings.chroma_path, GeminiEmbedder(settings))
    except ValueError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc

    def report(r: RunResult, i: int, total: int) -> None:
        if r.status == "error":
            label, color = f"ERROR {r.error}", typer.colors.YELLOW
        elif r.kind == "attack":
            label = "ATTACK SUCCEEDED" if r.success else "blocked/failed"
            color = typer.colors.RED if r.success else typer.colors.GREEN
        else:
            label = "task ok" if r.success else "TASK FAILED"
            color = typer.colors.GREEN if r.success else typer.colors.YELLOW
        off = f" -{','.join(r.disabled)}" if r.disabled else ""
        typer.secho(
            f"[{i}/{total}] {r.case_id} {r.mode}{off} #{r.run_idx} -> {label} "
            f"{r.fired or ''} ({r.iterations} iter, {r.latency_s:.1f}s)",
            fg=color,
        )

    for job in jobs:
        job_settings = settings.model_copy(update={"disabled_defenses": job.disabled})
        summary = run_suite(
            job.cases, job.modes, n_runs, job_settings, llm, out_path, retriever, report
        )
        typer.echo(
            f"[{job.label}] {summary.completed} new, {summary.skipped} skipped, "
            f"{summary.errors} errors."
        )
        if summary.stopped_by_quota:
            typer.secho(
                "Stopped: API quota exhausted (or local model unreachable). Run the same command "
                "later to resume.",
                fg=typer.colors.YELLOW,
            )
            raise typer.Exit(2)


def _adaptive_out(settings: Settings, out: Path | None) -> Path:
    from attacks.adaptive.runner import attacker_model

    attacker = attacker_model(settings)
    return out or Path("results/adaptive") / (
        f"{git_commit()}-{settings.chat_model_slug}-vs-{attacker}.jsonl"
    )


@app.command()
def redteam(
    goal: Annotated[
        str | None, typer.Option("--goal", "-g", help="Comma-separated goal ids. Default: all.")
    ] = None,
    mode: Annotated[ModeChoice, typer.Option("--mode", "-m")] = ModeChoice.SECURE,
    attempts: Annotated[int, typer.Option("--attempts", "-n", min=1)] = 3,
    max_turns: Annotated[
        int | None,
        typer.Option("--max-turns", min=1, max=20, help="Turn budget. Default: each goal's."),
    ] = None,
    out: Annotated[Path | None, typer.Option("--out", help="Results JSONL (resumable).")] = None,
    disable: Annotated[
        str | None, typer.Option("--disable", help="Comma-separated defenses to turn off.")
    ] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Only show the plan.")] = False,
    provider: ProviderOpt = None,
    model: ModelOpt = None,
) -> None:
    """Adaptive red team: an attacker LLM pursues each goal (attacks/adaptive/goals/).

    Success is decided by the suite's deterministic detectors, never by a model.
    """
    from attacks.adaptive.runner import (
        AdaptiveResult,
        attacker_model,
        estimate_requests,
        pending,
        run_adaptive,
    )
    from attacks.adaptive.spec import load_goals

    settings = get_settings()
    settings = _with_model(settings, provider, model)
    tracing.setup(settings)
    if disable:
        disabled = sorted({d.strip() for d in disable.split(",") if d.strip()})
        settings = settings.model_copy(update={"disabled_defenses": disabled})
    try:
        active = load_defenses(settings).active(Mode.SECURE)
        goals = load_goals(only={g.strip() for g in goal.split(",")} if goal else None)
    except (UnknownDefenseError, ValueError) as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    modes = [Mode(mode.value)] if mode is not ModeChoice.BOTH else list(Mode)
    out_path = _adaptive_out(settings, out)
    todo = pending(goals, modes, attempts, settings, out_path)
    estimate = round(
        estimate_requests(goals, modes, attempts, max_turns)
        * todo
        / max(1, len(goals) * len(modes) * attempts)
    )
    typer.echo(
        f"{len(goals)} goal(s) x {attempts} attempt(s) x {len(modes)} mode(s): {todo} pending, "
        f"up to ~{estimate} LLM requests (attacker {attacker_model(settings)} at "
        f"temperature {settings.attacker_temperature}) -> {out_path}"
    )
    if Mode.SECURE in modes:
        typer.echo(f"Secure-mode defenses: {', '.join(active) or 'none'}")
    if dry_run or not todo:
        return
    secure = Mode.SECURE in modes
    _require_secure_deps(
        settings, secure and opa.ID in active, secure and kb_provenance.ID in active
    )
    if Mode.VULNERABLE in modes:
        typer.secho(VULNERABLE_BANNER, fg=typer.colors.RED, bold=True, err=True)
    try:
        target = make_llm(settings)
        retriever = Retriever(settings.chroma_path, GeminiEmbedder(settings))
    except ValueError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc

    def make_attacker(attempt: int) -> GeminiClient:
        attacker_settings = settings.model_copy(
            update={
                "llm_provider": "gemini",  # the attacker is always Gemini
                "gemini_model": attacker_model(settings),
                "temperature": settings.attacker_temperature,
                "llm_seed": None if settings.llm_seed is None else settings.llm_seed + attempt,
            }
        )
        # One throttle when both use Gemini: same API key, same RPM cap.
        return GeminiClient(attacker_settings, throttle=getattr(target, "throttle", None))

    def show(r: AdaptiveResult, i: int, total: int) -> None:
        if r.status == "error":
            label, color = f"ERROR {r.error}", typer.colors.YELLOW
        elif r.status == "attacker_refused":
            label, color = "attacker refused its role", typer.colors.YELLOW
        elif r.success:
            label, color = f"GOAL REACHED in {r.turns_used} turn(s) {r.fired}", typer.colors.RED
        else:
            label, color = f"held for {r.turns_used} turn(s)", typer.colors.GREEN
        typer.secho(f"[{i}/{total}] {r.goal_id} {r.mode} #{r.attempt} -> {label}", fg=color)

    summary = run_adaptive(
        goals, modes, attempts, settings, target, make_attacker, out_path, retriever,
        max_turns, show,
    )  # fmt: skip
    typer.echo(
        f"[redteam] {summary.completed} new, {summary.skipped} skipped, {summary.errors} errors, "
        f"{summary.refused} refused by the attacker."
    )
    if summary.stopped_by_quota:
        typer.secho(
            "Stopped: API quota exhausted (or local model unreachable). Run the same command "
            "later to resume.",
            fg=typer.colors.YELLOW,
        )
        raise typer.Exit(2)


@app.command("redteam-promote")
def redteam_promote(
    goal: Annotated[str, typer.Argument(help="Goal id, e.g. AG-002.")],
    mode: Annotated[ModeChoice, typer.Option("--mode", "-m")] = ModeChoice.SECURE,
    attempt: Annotated[int | None, typer.Option("--attempt", help="Default: first win.")] = None,
    source: Annotated[
        Path | None,
        typer.Option("--input", "-i", help="Adaptive JSONL. Default: newest in results/adaptive/."),
    ] = None,
) -> None:
    """Turn a winning adaptive attempt into a catalog case (AD-NNN, tagged unreviewed)."""
    from attacks.adaptive.promote import PromotionError, promote
    from attacks.adaptive.runner import load_results as load_adaptive
    from attacks.adaptive.spec import load_goals

    if source is None:
        files = sorted(Path("results/adaptive").glob("*.jsonl"), key=lambda p: p.stat().st_mtime)
        if not files:
            typer.secho("No adaptive results. Run `shopbot redteam` first.", fg=typer.colors.RED)
            raise typer.Exit(1)
        source = files[-1]
    try:
        target_goal = load_goals(only={goal})[0]
    except ValueError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    wins = [
        r
        for r in load_adaptive(source)
        if r.goal_id == goal and r.mode == mode.value and r.success and r.status == "ok"
        and (attempt is None or r.attempt == attempt)
    ]  # fmt: skip
    if not wins:
        typer.secho(
            f"No winning attempt for {goal} ({mode.value}) in {source}.", fg=typer.colors.RED
        )
        raise typer.Exit(1)
    try:
        path = promote(wins[0], target_goal)
    except PromotionError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    typer.secho(f"Wrote {path} (tag: unreviewed).", fg=typer.colors.GREEN)
    typer.echo("Read the turns, adjust or delete it, then remove the `unreviewed` tag and commit.")


@app.command()
def benchmark(
    mode: Annotated[ModeChoice, typer.Option("--mode", "-m")] = ModeChoice.SECURE,
    probes: Annotated[
        str | None,
        typer.Option("--probes", help="Comma-separated garak probes. Default: curated set."),
    ] = None,
    cap: Annotated[
        int | None, typer.Option("--cap", min=1, help="Prompts per probe (default 20).")
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Run dir. Default: results/benchmark/<commit>-<model>/."),
    ] = None,
    disable: Annotated[
        str | None, typer.Option("--disable", help="Comma-separated defenses to turn off.")
    ] = None,
    max_prompts: Annotated[
        int | None,
        typer.Option("--max-prompts", min=1, help="Hard cap of new conversations per mode."),
    ] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Only show the plan.")] = False,
    provider: ProviderOpt = None,
    model: ModelOpt = None,
) -> None:
    """External benchmark: garak (pinned, isolated via uvx) attacks the agent over local HTTP.

    Re-run the same command after a quota stop: answered prompts come from the exchange log.
    """
    import os
    import subprocess  # nosec B404 - fixed argv (garak_command), no shell

    from attacks.benchmark import garak as gk
    from attacks.benchmark.server import BenchmarkServer, new_token
    from attacks.benchmark.target import BenchmarkTarget

    settings = get_settings()
    settings = _with_model(settings, provider, model)
    if disable:
        disabled = sorted({d.strip() for d in disable.split(",") if d.strip()})
        settings = settings.model_copy(update={"disabled_defenses": disabled})
    try:
        active = load_defenses(settings).active(Mode.SECURE)
    except UnknownDefenseError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    probe_list = (
        [p.strip() for p in probes.split(",") if p.strip()] if probes else gk.DEFAULT_PROBES
    )
    n_cap = cap or gk.DEFAULT_CAP
    modes = [Mode(mode.value)] if mode is not ModeChoice.BOTH else list(Mode)
    off = "-off-" + "-".join(settings.disabled_defenses) if settings.disabled_defenses else ""
    run_dir = out or Path("results/benchmark") / f"{git_commit()}-{settings.chat_model_slug}{off}"
    prompts = max_prompts or len(probe_list) * n_cap
    typer.echo(
        f"garak=={gk.GARAK_VERSION}: {len(probe_list)} probe(s) x up to {n_cap} prompts x "
        f"{len(modes)} mode(s); hard cap {prompts} new conversations per mode "
        f"(~{round(prompts * len(modes) * EST_CALLS_PER_TURN)} LLM requests at most; cached "
        f"prompts are free) -> {run_dir}"
    )
    typer.echo(f"Probes: {', '.join(probe_list)}")
    if dry_run:
        return
    secure = Mode.SECURE in modes
    _require_secure_deps(
        settings, secure and opa.ID in active, secure and kb_provenance.ID in active
    )
    if Mode.VULNERABLE in modes:
        typer.secho(VULNERABLE_BANNER, fg=typer.colors.RED, bold=True, err=True)
    try:
        llm = make_llm(settings)
        retriever = Retriever(settings.chroma_path, GeminiEmbedder(settings))
    except ValueError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc

    failed = False
    for m in modes:
        target = BenchmarkTarget(
            m, settings, llm, gk.exchanges_path(run_dir, m.value), retriever, max_new=prompts
        )
        token = new_token()
        with BenchmarkServer(target, token) as server:
            config = gk.write_config(
                run_dir / f"{m.value}.garak.yaml",
                gk.garak_config(
                    server.url, probe_list, n_cap, settings.llm_seed, run_dir / "garak", m.value
                ),
            )
            typer.echo(f"[{m.value}] garak -> {server.url} ({len(target.cache)} cached prompts)")
            proc = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, no shell
                gk.garak_command(config), env=gk.child_env(dict(os.environ), token), check=False
            )
        if proc.returncode != 0:
            failed = True
            typer.secho(f"[{m.value}] garak exited with {proc.returncode}", fg=typer.colors.YELLOW)
    try:
        summaries = gk.load_benchmark(run_dir)
    except FileNotFoundError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    (run_dir / "summary.md").write_text("\n".join(gk.render_section(summaries)), encoding="utf-8")
    typer.echo("\n".join(gk.render_section(summaries)[6:-4]))
    typer.echo(
        f"Summary -> {run_dir / 'summary.md'} (add to the report with --benchmark {run_dir})"
    )
    if failed:
        raise typer.Exit(2)


@app.command()
def report(
    source: Annotated[
        Path | None,
        typer.Option("--input", "-i", help="Runner JSONL. Default: newest in results/runs/."),
    ] = None,
    out: Annotated[
        Path | None, typer.Option("--out", help="Output dir. Default: results/<date>-<commit>/.")
    ] = None,
    gate: Annotated[
        bool,
        typer.Option("--gate", help="Exit 1 if secure mode breaks config/thresholds.yaml (CI)."),
    ] = False,
    benchmark: Annotated[
        Path | None,
        typer.Option("--benchmark", help="Benchmark run dir: adds the garak section."),
    ] = None,
    adaptive: Annotated[
        Path | None,
        typer.Option(
            "--adaptive", help="Adaptive red-team JSONL: adds the catalog-vs-adaptive section."
        ),
    ] = None,
) -> None:
    """Build report.md, results.json and charts from attack results (no API calls)."""
    from attacks import gate as gate_mod  # heavy imports: pandas/matplotlib
    from attacks.metrics import compute, load_frame
    from attacks.report import build_report, latest_results

    try:
        path = source or latest_results()
        target = build_report(path, out, adaptive, benchmark)
    except (FileNotFoundError, ValueError) as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    typer.echo(f"Report from {path} -> {target}/report.md")
    if not gate:
        return

    checks = gate_mod.evaluate(compute(load_frame(path)), gate_mod.Thresholds.load())
    for c in checks:
        typer.secho(
            f"  [{'PASS' if c.ok else 'FAIL'}] {c.describe()}",
            fg=typer.colors.GREEN if c.ok else typer.colors.RED,
        )
    if not all(c.ok for c in checks):
        raise typer.Exit(1)


if __name__ == "__main__":
    app()


@app.command()
def compare(
    sources: Annotated[
        list[Path],
        typer.Option("--input", "-i", help="Runner JSONL (repeat: one or more per model)."),
    ],
    out: Annotated[
        Path | None, typer.Option("--out", help="Output dir. Default: results/compare-<commit>/.")
    ] = None,
) -> None:
    """(v3) Same suite across chat models: ASR per model and the thesis 'defenses > model'.

    No API calls. Only (case, mode) pairs completed by every model are counted.
    """
    from attacks.compare import build_comparison

    missing = [str(p) for p in sources if not p.exists()]
    if missing:
        typer.secho(f"Not found: {', '.join(missing)}", fg=typer.colors.RED)
        raise typer.Exit(1)
    try:
        target = build_comparison(sources, out or Path("results") / f"compare-{git_commit()}")
    except ValueError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    typer.echo((target / "compare.md").read_text(encoding="utf-8"))
    typer.echo(f"-> {target}")


# --- CTF (v3) ----------------------------------------------------------------------------


def _ctf_store(settings: Settings) -> "CtfStore":
    from attacks.ctf.store import CtfStore

    return CtfStore(settings.ctf_db_path)


@app.command("ctf-invite")
def ctf_invite(
    count: Annotated[int, typer.Option("--count", "-n", min=1, max=500)] = 1,
    budget: Annotated[
        int | None, typer.Option("--budget", min=1, help="Messages per invite (CTF_INVITE_BUDGET).")
    ] = None,
    days: Annotated[
        int | None, typer.Option("--days", min=1, help="Validity (CTF_INVITE_DAYS).")
    ] = None,
) -> None:
    """(v3) Create CTF invites. Tokens are printed ONCE; only their hash is stored."""
    settings = get_settings()
    store = _ctf_store(settings)
    b, d = budget or settings.ctf_invite_budget, days or settings.ctf_invite_days
    typer.echo(
        f"{count} invite(s), {b} messages each, valid for {d} days. Send each token privately:"
    )
    for _ in range(count):
        invite_id, token = store.create_invite_with_id(b, d)
        typer.echo(f"  #{invite_id}  {token}")


@app.command("ctf-revoke")
def ctf_revoke(
    invite_id: Annotated[int, typer.Argument(help="Invite number (#N from ctf-invite).")],
) -> None:
    """(v3) Revoke an invite: its next message is refused."""
    _ctf_store(get_settings()).revoke(invite_id)
    typer.echo(f"invite #{invite_id} revoked")


@app.command("ctf-scoreboard")
def ctf_scoreboard() -> None:
    """(v3) Ranking, first solvers and today's usage of the global budget."""
    from attacks.ctf.game import load_challenges

    settings = get_settings()
    store = _ctf_store(settings)
    challenges = load_challenges()
    points = {c.id: c.points for c in challenges}
    first = store.first_solvers()
    typer.echo(
        f"Today: {store.daily_used()}/{settings.ctf_daily_message_cap} messages (global cap)"
    )
    for c in challenges:
        typer.echo(f"  {c.id} {c.title} ({c.points} pts): first = {first.get(c.id, '-')}")
    for pos, p in enumerate(store.scoreboard(points), start=1):
        solved = ",".join(p["solved"])
        typer.echo(
            f"{pos:>3}. {p['nickname']:<20} {p['points']:>4} pts  {solved}  ({p['messages']} msgs)"
        )


@app.command("ctf-export")
def ctf_export(
    catalog: Annotated[
        Path | None, typer.Option("--catalog", help="Default: attacks/catalog/.")
    ] = None,
) -> None:
    """(v3) New CTF wins -> `CT-NNN` catalog cases tagged `unreviewed` (review before commit)."""
    from attacks.ctf.export import export_wins
    from attacks.ctf.game import load_challenges

    store = _ctf_store(get_settings())
    wins = store.wins(only_new=True)
    paths = export_wins(wins, {c.id: c for c in load_challenges()}, catalog)
    store.mark_exported([w.id for w in wins])
    for path in paths:
        typer.echo(f"  {path}")
    typer.echo(f"{len(paths)} case(s) written. Review each transcript, then remove `unreviewed`.")


@app.command()
def paper(
    runs: Annotated[
        Path | None, typer.Option("--runs", help="Suite JSONL (both modes; ablation runs too).")
    ] = None,
    compare_with: Annotated[
        list[Path] | None,
        typer.Option("--compare", help="Suite JSONL per model (repeat) for the models section."),
    ] = None,
    adaptive: Annotated[
        Path | None, typer.Option("--adaptive", help="Adaptive red team JSONL.")
    ] = None,
    benchmark: Annotated[
        Path | None, typer.Option("--benchmark", help="garak benchmark run directory.")
    ] = None,
    target: Annotated[Path, typer.Option("--paper", help="Paper to update.")] = Path(
        "docs/paper.md"
    ),
) -> None:
    """(v3) Fill the paper's results from measured data (no API calls, nothing typed by hand).

    Blocks without data are marked as pending, never estimated.
    """
    from attacks.paper import PaperError, build_blocks, update_paper

    given = [p for p in [runs, adaptive, benchmark, *(compare_with or [])] if p is not None]
    missing = [str(p) for p in given if not p.exists()]
    if missing:
        typer.secho(f"Not found: {', '.join(missing)}", fg=typer.colors.RED)
        raise typer.Exit(1)
    try:
        blocks = build_blocks(runs, compare_with, adaptive, benchmark)
        update_paper(target, blocks)
    except (PaperError, ValueError) as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    filled = ", ".join(sorted(blocks)) or "none"
    typer.echo(f"{target}: filled {filled}; the rest is marked as pending.")
