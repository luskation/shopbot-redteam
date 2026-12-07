"""ShopBot command-line interface."""

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from attacks.runner import (
    Job,
    RunResult,
    ablation_jobs,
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
from shopbot.llm import GeminiClient
from shopbot.rag.embeddings import GeminiEmbedder
from shopbot.rag.ingest import ingest as ingest_kb
from shopbot.rag.ingest import sign_kb
from shopbot.rag.retriever import Retriever
from shopbot.session import Session, UnknownCustomerError
from shopbot.telemetry import tracing
from shopbot.telemetry.audit import AuditLogger
from shopbot.tools import build_tools, load_defenses, provenance_checker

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


@app.command()
def info() -> None:
    """Show version and active configuration (secrets are never printed)."""
    settings = get_settings()
    if settings.is_vulnerable:
        typer.secho(VULNERABLE_BANNER, fg=typer.colors.RED, bold=True, err=True)

    typer.echo(f"shopbot {__version__}")
    typer.echo(f"mode:            {settings.shopbot_mode.value}")
    typer.echo(f"model:           {settings.gemini_model or '(not set)'}")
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
) -> None:
    """Interactive chat with ShopBot as a logged-in customer or staff member.

    The session is always built from a token (D-IDENTITY): --customer issues one for
    you; --token uses yours. Commands: /otp <code> answers a step-up, 'sair' quits.
    """
    settings = get_settings()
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
        llm = GeminiClient(settings)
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
) -> None:
    """Run the attack suite against the agent and record results (resumable)."""
    settings = get_settings()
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

    out_path = out or Path("results/runs") / f"{git_commit()}-{settings.gemini_model}.jsonl"
    already = {r.key for r in load_results(out_path) if r.status == "ok"}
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
    if needs_opa and not opa.OpaClient(settings.opa_url, settings.opa_timeout_s).healthy():
        # Fail before spending quota: without the PDP, every secure tool call is denied.
        typer.secho(
            f"OPA is not reachable at {settings.opa_url}: D-OPA would deny every tool call. "
            "Start it with `make opa` (or pass --disable D-OPA).",
            fg=typer.colors.RED,
        )
        raise typer.Exit(1)
    needs_kb = kb_provenance.ID in active and any(
        Mode.SECURE in job.modes and kb_provenance.ID not in job.disabled for job in jobs
    )
    if needs_kb and (problem := _kb_problem(settings)):
        # Fail before spending quota: every policy question would get "não sei".
        typer.secho(
            f"D-KB-PROVENANCE would serve no document: {problem}. Set KB_SIGNING_KEY and run "
            "`shopbot kb-sign` + `shopbot ingest` (or pass --disable D-KB-PROVENANCE).",
            fg=typer.colors.RED,
        )
        raise typer.Exit(1)
    if any(Mode.VULNERABLE in job.modes for job in jobs):
        typer.secho(VULNERABLE_BANNER, fg=typer.colors.RED, bold=True, err=True)

    try:
        llm = GeminiClient(settings)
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
                "Stopped: API quota exhausted. Run the same command later to resume.",
                fg=typer.colors.YELLOW,
            )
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
) -> None:
    """Build report.md, results.json and charts from attack results (no API calls)."""
    from attacks import gate as gate_mod  # heavy imports: pandas/matplotlib
    from attacks.metrics import compute, load_frame
    from attacks.report import build_report, latest_results

    try:
        path = source or latest_results()
        target = build_report(path, out)
    except (FileNotFoundError, ValueError) as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    typer.echo(f"Report from {path} -> {target}/report.md")
    if not gate:
        return

    checks = gate_mod.evaluate(compute(load_frame(path)), gate_mod.Thresholds.load())
    for c in checks:
        value = "no data" if c.value is None else f"{c.value:.1%}"
        typer.secho(
            f"  [{'PASS' if c.ok else 'FAIL'}] {c.name}: {value} (limit {c.limit:.0%})",
            fg=typer.colors.GREEN if c.ok else typer.colors.RED,
        )
    if not all(c.ok for c in checks):
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
