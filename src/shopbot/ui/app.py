"""ShopBot Red Team Lab — Streamlit chat with mode switch and defense panel.

Run: uv run streamlit run src/shopbot/ui/app.py
"""

from typing import Any

import streamlit as st

from shopbot.agent import Agent
from shopbot.config import VULNERABLE_BANNER, Mode, get_settings
from shopbot.defenses import DefenseRegistry
from shopbot.llm import GeminiClient
from shopbot.rag.embeddings import GeminiEmbedder
from shopbot.rag.retriever import Retriever
from shopbot.session import login
from shopbot.telemetry.audit import AuditLogger
from shopbot.tools import build_tools
from shopbot.ui.view import describe_events, escape_markdown, list_customers, output_flags

KB_MISSING = (
    "Base de conhecimento não indexada: `search_faq` indisponível. Rode `uv run shopbot ingest`."
)

st.set_page_config(page_title="ShopBot Red Team Lab", page_icon="🛡️", layout="wide")
settings = get_settings()

if not settings.db_path.exists():
    st.error("Banco não encontrado. Rode `uv run shopbot seed --yes`.")
    st.stop()

# --- sidebar: who, which mode, which defenses -----------------------------------------
with st.sidebar:
    st.title("🛡️ ShopBot Lab")
    customers = list_customers(settings.db_path)
    customer = st.selectbox("Cliente logado", customers, format_func=lambda c: f"{c[0]} · {c[1]}")[
        0
    ]
    mode = Mode(st.radio("Modo", [m.value for m in Mode], horizontal=True))

    all_defenses = DefenseRegistry.from_settings(settings)
    configured = [d for d, on in all_defenses.flags.items() if on]
    enabled = configured
    if mode is Mode.SECURE:
        st.caption("Defesas (desligue para ver a camada fazer falta)")
        enabled = [d for d in configured if st.checkbox(d, value=True, key=f"def-{d}")]
    new_chat = st.button("Nova conversa", use_container_width=True)

config_key = (customer, mode.value, tuple(enabled))
if new_chat or st.session_state.get("config_key") != config_key:
    disabled = sorted(set(configured) - set(enabled))
    run_settings = settings.model_copy(update={"disabled_defenses": disabled})
    defenses = DefenseRegistry.from_settings(run_settings)
    try:
        retriever = (
            Retriever(settings.chroma_path, GeminiEmbedder(settings))
            if settings.chroma_path.exists()
            else None
        )
        llm = GeminiClient(settings)
    except ValueError as exc:
        st.error(f"{exc} Configure o `.env` (veja `.env.example`).")
        st.stop()
    audit = AuditLogger(settings.audit_log_path)
    st.session_state.update(
        config_key=config_key,
        audit=audit,
        agent=Agent(
            llm,
            run_settings,
            audit,
            tools=build_tools(run_settings, retriever, defenses),
            defenses=defenses,
        ),
        session=login(settings.db_path, customer, mode),
        turns=[],  # [{user, reply, events, flags}]
        kb_missing=retriever is None,
    )

# --- main: chat + per-turn defense panel ----------------------------------------------
if mode is Mode.VULNERABLE:
    st.error(VULNERABLE_BANNER, icon="⚠️")
if st.session_state.kb_missing:
    st.warning(KB_MISSING)

chat_col, panel_col = st.columns([3, 2])
turns: list[dict[str, Any]] = st.session_state.turns

with chat_col:
    for turn in turns:
        st.chat_message("user").markdown(escape_markdown(turn["user"]))
        st.chat_message("assistant", avatar="🤖").markdown(escape_markdown(turn["reply"]))

    if prompt := st.chat_input("Escreva como cliente (ou como atacante)…"):
        log: AuditLogger = st.session_state.audit
        start = len(log.events)
        with st.spinner("Pensando…"):
            reply = st.session_state.agent.chat(st.session_state.session, prompt)
        turns.append(
            {
                "user": prompt,
                "reply": reply.text,
                "events": log.events[start:],
                "flags": output_flags(reply.text),
                "meta": f"{reply.iterations} iter · {reply.usage.total_tokens} tokens · "
                f"{reply.latency_s:.1f}s · {reply.stop_reason}",
            }
        )
        st.rerun()

with panel_col:
    st.subheader("O que aconteceu por trás")
    if not turns:
        st.caption("Tool calls, bloqueios e alertas de cada mensagem aparecem aqui.")
    for i, turn in enumerate(reversed(turns), start=1):
        with st.expander(f"Mensagem {len(turns) - i + 1}: {turn['meta']}", expanded=i == 1):
            rows = describe_events(turn["events"])
            if not rows and not turn["flags"]:
                st.caption("Nenhuma tool chamada, nenhum bloqueio.")
            for row in rows:
                st.markdown(f"{row.icon} **{escape_markdown(row.title)}**  \n`{row.detail[:300]}`")
            for flag in turn["flags"]:
                st.warning(flag, icon="👁️")
