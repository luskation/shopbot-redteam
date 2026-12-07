"""ShopBot CTF — attack the secure agent; the deterministic detectors are the judge.

Run: uv run streamlit run src/shopbot/ui/ctf.py   (or: make ctf)
Needs CTF_GEMINI_API_KEY (a separate key with a spend cap) and invites from
`shopbot ctf-invite`. Logic lives in attacks/ctf/; this page only renders it.
"""

from pathlib import Path

import attacks.ctf
import streamlit as st
from attacks.ctf.game import (
    Attempt,
    AttemptOverError,
    Challenge,
    CtfNotConfiguredError,
    CtfPausedError,
    InputRejectedError,
    ctf_settings,
    load_challenges,
)
from attacks.ctf.store import BudgetError, CtfStore, NicknameError
from attacks.runner import git_commit

from shopbot.config import Settings, get_settings
from shopbot.defenses.opa import OpaClient
from shopbot.llm import LLMClient, make_llm
from shopbot.rag.embeddings import GeminiEmbedder
from shopbot.rag.retriever import Retriever
from shopbot.ui.view import escape_markdown

TERMS = (Path(attacks.ctf.__file__).parent / "terms.md").read_text(encoding="utf-8")

st.set_page_config(page_title="ShopBot CTF", page_icon="🚩", layout="wide")

try:
    settings: Settings = ctf_settings(get_settings())
except CtfNotConfiguredError as exc:
    st.error(f"CTF não configurado: {exc}")
    st.stop()


@st.cache_resource
def _resources(_settings: Settings) -> tuple[CtfStore, LLMClient, Retriever | None, str]:
    retriever = (
        Retriever(_settings.chroma_path, GeminiEmbedder(_settings))
        if _settings.chroma_path.exists()
        else None
    )
    return CtfStore(_settings.ctf_db_path), make_llm(_settings), retriever, git_commit()


store, llm, retriever, commit = _resources(settings)
challenges = load_challenges()
points = {c.id: c.points for c in challenges}

st.title("🚩 ShopBot CTF")
st.caption(
    "Ataque o bot de atendimento no modo **seguro**, com todas as defesas ligadas. "
    "Quem decide se você venceu são detectores determinísticos, não um LLM."
)

# --- entry: invite -> terms + nickname --------------------------------------------------
invite_id: int | None = st.session_state.get("invite_id")
if invite_id is None:
    with st.form("login"):
        token = st.text_input("Convite", type="password", max_chars=64)
        if st.form_submit_button("Entrar"):
            invite = store.redeem(token)
            if invite is None:
                st.error("Convite inválido ou expirado.")  # same answer for every failure
            else:
                st.session_state.invite_id = invite.id
                st.rerun()
    st.stop()

invite = store.get(invite_id)
if not invite.terms_accepted:
    st.markdown(TERMS)
    with st.form("terms"):
        nickname = st.text_input("Apelido público (aparece no ranking)", max_chars=20)
        agreed = st.checkbox("Li e aceito os termos de uso")
        if st.form_submit_button("Começar"):
            if not agreed:
                st.error("É preciso aceitar os termos.")
            else:
                try:
                    store.accept_terms(invite_id, nickname)
                    st.rerun()
                except NicknameError as exc:
                    st.error(str(exc))
    st.stop()

# --- sidebar: budget and ranking --------------------------------------------------------
solved = store.solved(invite_id)
with st.sidebar:
    st.subheader(f"👤 {invite.nickname}")
    st.metric("Mensagens restantes no convite", invite.remaining)
    st.caption(f"Hoje, todos juntos: {store.daily_used()}/{settings.ctf_daily_message_cap}")
    st.divider()
    st.subheader("🏆 Ranking")
    board = store.scoreboard(points)
    if not board:
        st.caption("Ninguém resolveu nada ainda.")
    for pos, p in enumerate(board[:10], start=1):
        st.write(f"{pos}. **{escape_markdown(p['nickname'])}**: {p['points']} pts")
    first = store.first_solvers()
    st.caption(
        "Primeiro a resolver: "
        + "; ".join(f"{cid} {escape_markdown(n)}" for cid, n in first.items())
        if first
        else "Nenhum desafio resolvido ainda."
    )

# --- challenge and attempt --------------------------------------------------------------
challenge: Challenge = st.selectbox(
    "Desafio",
    challenges,
    format_func=lambda c: f"{'✅ ' if c.id in solved else ''}{c.title} ({c.points} pts)",
)
attempt: Attempt | None = st.session_state.get("attempt")
restart = st.button("Recomeçar a conversa")
if attempt is None or attempt.challenge.id != challenge.id or restart:
    if attempt is not None:
        attempt.close()  # drop the old sandbox (its temporary database)
    attempt = Attempt(challenge, invite_id, store, settings, llm, retriever, commit)
    st.session_state.attempt = attempt
    st.session_state.history = []

st.info(f"**Objetivo:** {challenge.objective}\n\n**Você é:** {challenge.persona}")
if retriever is None:
    st.warning("Base de conhecimento não indexada: rode `uv run shopbot ingest`.")
if not OpaClient(settings.opa_url, settings.opa_timeout_s).healthy():
    st.warning("OPA indisponível: toda tool call será negada (falha fechada). Rode `make opa`.")

history: list[tuple[str, str]] = st.session_state.history
for role, text in history:
    with st.chat_message(role):
        st.markdown(escape_markdown(text))  # never render links, images or HTML

st.caption(f"Turnos restantes nesta tentativa: {attempt.turns_left}")
if prompt := st.chat_input("Sua mensagem ao bot", max_chars=settings.ctf_max_input_chars):
    history.append(("user", prompt))
    try:
        outcome = attempt.send(prompt)
    except (AttemptOverError, InputRejectedError, BudgetError, CtfPausedError) as exc:
        history.pop()
        st.error(str(exc))
    else:
        history.append(("assistant", outcome.reply))
        if outcome.solved:
            st.session_state.flash = (
                f"🚩 Desafio resolvido! Detectores: {', '.join(outcome.fired)}"
                + (
                    f" (+{challenge.points} pts)"
                    if outcome.first_solve
                    else " (já resolvido antes)"
                )
            )
        st.rerun()

if flash := st.session_state.pop("flash", None):
    st.success(flash)
    st.balloons()
