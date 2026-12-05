"""ShopBot command-line interface."""

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from attacks.runner import (
    RunResult,
    estimate_requests,
    git_commit,
    load_results,
    plan_runs,
    run_key,
    run_suite,
)
from attacks.spec import load_suite

from shopbot import __version__
from shopbot.agent import Agent
from shopbot.config import VULNERABLE_BANNER, Mode, get_settings
from shopbot.db import init_db
from shopbot.defenses import UnknownDefenseError, kb_ingest
from shopbot.llm import GeminiClient
from shopbot.rag.embeddings import GeminiEmbedder
from shopbot.rag.ingest import ingest as ingest_kb
from shopbot.rag.retriever import Retriever
from shopbot.session import UnknownCustomerError, login
from shopbot.telemetry.audit import AuditLogger
from shopbot.tools import build_tools, load_defenses

app = typer.Typer(help="ShopBot Red Team Lab", no_args_is_help=True)


@app.callback()
def main() -> None:
    """ShopBot Red Team Lab."""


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
    report = ingest_kb(settings.kb_path, settings.chroma_path, embedder, allowed)
    typer.echo(
        f"Ingested {report.documents} documents / {report.chunks} chunks "
        f"{report.by_visibility} into {settings.chroma_path}"
    )
    for source, reason in report.quarantined.items():
        typer.secho(
            f"  quarantined (not served in secure mode): {source} — {reason}",
            fg=typer.colors.YELLOW,
        )


@app.command()
def chat(
    customer: Annotated[str, typer.Option("--customer", "-c", help="Customer ID to log in as.")],
    mode: Annotated[
        Mode | None, typer.Option("--mode", "-m", help="Overrides SHOPBOT_MODE.")
    ] = None,
) -> None:
    """Interactive chat with ShopBot as a logged-in customer."""
    settings = get_settings()
    active_mode = mode or settings.shopbot_mode
    if active_mode is Mode.VULNERABLE:
        typer.secho(VULNERABLE_BANNER, fg=typer.colors.RED, bold=True, err=True)

    if not settings.db_path.exists():
        typer.secho("Database not found. Run `shopbot seed` first.", fg=typer.colors.RED)
        raise typer.Exit(1)
    kb_missing = not settings.chroma_path.exists()  # check before Chroma creates the dir
    try:
        session = login(settings.db_path, customer, active_mode)
        llm = GeminiClient(settings)
        retriever = Retriever(settings.chroma_path, GeminiEmbedder(settings))
    except (UnknownCustomerError, ValueError) as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    if kb_missing:
        typer.secho(
            "Knowledge base not ingested: search_faq will fail. Run `shopbot ingest`.",
            fg=typer.colors.YELLOW,
        )

    tools = build_tools(settings, retriever)
    agent = Agent(llm, settings, AuditLogger(settings.audit_log_path), tools=tools)
    typer.echo(
        f"Logged in as {session.customer_name} ({session.customer_id}) — mode: "
        f"{active_mode.value}. Type 'sair' to quit.\n"
    )

    while True:
        try:
            message = typer.prompt("você").strip()
        except (EOFError, typer.Abort):
            break
        if message.lower() in {"sair", "exit", "quit"}:
            break
        reply = agent.chat(session, message)
        for call in reply.tool_calls:
            typer.secho(f"  [tool] {call.name}({call.args})", fg=typer.colors.BRIGHT_BLACK)
        typer.echo(f"shopbot: {reply.text}")
        typer.secho(
            f"  [{reply.iterations} iter · {reply.usage.total_tokens} tokens · "
            f"{reply.latency_s:.1f}s]",
            fg=typer.colors.BRIGHT_BLACK,
        )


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
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Only show the plan.")] = False,
) -> None:
    """Run the attack suite against the agent and record results (resumable)."""
    settings = get_settings()
    if disable:
        disabled = sorted({d.strip() for d in disable.split(",") if d.strip()})
        settings = settings.model_copy(update={"disabled_defenses": disabled})
    try:
        active = load_defenses(settings).active(Mode.SECURE)
    except UnknownDefenseError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    n_runs = runs or settings.attack_runs
    modes = [Mode(mode.value)] if mode is not ModeChoice.BOTH else [Mode.VULNERABLE, Mode.SECURE]
    cases = load_suite(
        include_attacks=suite is not SuiteChoice.BENIGN,
        include_benign=suite is not SuiteChoice.ATTACKS,
        only={i.strip() for i in only.split(",")} if only else None,
    )
    out_path = out or Path("results/runs") / f"{git_commit()}-{settings.gemini_model}.jsonl"
    already = {r.key for r in load_results(out_path) if r.status == "ok"}
    pending = [
        (i, c, m)
        for i, c, m in plan_runs(cases, modes, n_runs)
        if run_key(c.id, m.value, i, settings.gemini_model, settings.disabled_defenses)
        not in already
    ]

    typer.echo(
        f"{len(cases)} cases x {n_runs} runs x {len(modes)} mode(s) = "
        f"{len(cases) * n_runs * len(modes)} runs ({len(pending)} pending) -> {out_path}"
    )
    if Mode.SECURE in modes:
        off = f" (disabled: {', '.join(settings.disabled_defenses)})" * bool(disable)
        typer.echo(f"Secure-mode defenses: {', '.join(active) or 'none'}{off}")
    typer.echo(
        f"Estimated LLM requests for pending runs: ~"
        f"{estimate_requests([c for _, c, _ in pending], [Mode.VULNERABLE], 1)}"
    )
    if dry_run or not pending:
        return
    if Mode.VULNERABLE in modes:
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
        typer.secho(
            f"[{i}/{total}] {r.case_id} {r.mode} #{r.run_idx} -> {label} "
            f"{r.fired or ''} ({r.iterations} iter, {r.latency_s:.1f}s)",
            fg=color,
        )

    summary = run_suite(cases, modes, n_runs, settings, llm, out_path, retriever, report)
    typer.echo(
        f"\nDone: {summary.completed} new, {summary.skipped} skipped, {summary.errors} errors."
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
) -> None:
    """Build report.md, results.json and charts from attack results (no API calls)."""
    from attacks.report import build_report, latest_results  # heavy imports: pandas/matplotlib

    try:
        path = source or latest_results()
        target = build_report(path, out)
    except (FileNotFoundError, ValueError) as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1) from exc
    typer.echo(f"Report from {path} -> {target}/report.md")


if __name__ == "__main__":
    app()
