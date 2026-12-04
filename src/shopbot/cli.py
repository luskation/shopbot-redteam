"""ShopBot command-line interface."""

from typing import Annotated

import typer

from shopbot import __version__
from shopbot.agent import Agent
from shopbot.config import VULNERABLE_BANNER, Mode, get_settings
from shopbot.db import init_db
from shopbot.llm import GeminiClient
from shopbot.rag.embeddings import GeminiEmbedder
from shopbot.rag.ingest import ingest as ingest_kb
from shopbot.rag.retriever import Retriever
from shopbot.session import UnknownCustomerError, login
from shopbot.telemetry.audit import AuditLogger
from shopbot.tools import build_tools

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
    report = ingest_kb(settings.kb_path, settings.chroma_path, embedder)
    typer.echo(
        f"Ingested {report.documents} documents / {report.chunks} chunks "
        f"{report.by_visibility} into {settings.chroma_path}"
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


if __name__ == "__main__":
    app()
