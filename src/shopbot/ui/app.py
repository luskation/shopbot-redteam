"""ShopBot Red Team Lab — Streamlit chat with mode switch and defense panel.

Run: uv run streamlit run src/shopbot/ui/app.py
"""

from typing import Any

import streamlit as st

from shopbot.agent import Agent
from shopbot.auth import issue_token, session_from_token
from shopbot.config import VULNERABLE_BANNER, Mode, get_settings
from shopbot.defenses import DefenseRegistry
from shopbot.defenses.opa import OpaClient
from shopbot.llm import GeminiClient
from shopbot.rag.embeddings import GeminiEmbedder
from shopbot.rag.retriever import Retriever
from shopbot.session import Session
from shopbot.telemetry import tracing
from shopbot.telemetry.audit import AuditLogger
from shopbot.tools import build_tools
from shopbot.ui.view import (
    SEVERITY_ICON,
    describe_events,
    escape_markdown,
    list_users,
    load_alerts,
    output_flags,
)

KB_MISSING = (
    "Base de conhecimento não indexada: `search_faq` indisponível. Rode `uv run shopbot ingest`."
)

st.set_page_config(page_title="ShopBot Red Team Lab", page_icon="🛡️", layout="wide")
settings = get_settings()
tracing.setup(settings)  # OTLP export only if OTEL_EXPORTER_OTLP_ENDPOINT is set

if not settings.db_path.exists():
    st.error("Banco não encontrado. Rode `uv run shopbot seed --yes`.")
    st.stop()

# --- sidebar: who, which mode, which defenses -----------------------------------------
with st.sidebar:
    st.title("🛡️ ShopBot Lab")
    users = list_users(settings.db_path)
    customer = st.selectbox(
        "Usuário logado (cliente ou atendente)", users, format_func=lambda u: u.label
    ).id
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
            tools=build_tools(run_settings, retriever, defenses, llm=llm),
            defenses=defenses,
        ),
        # D-IDENTITY: the simulated login mints a signed token; the session comes from it.
        session=session_from_token(
            issue_token(settings.db_path, customer, settings),
            settings.db_path,
            mode,
            run_settings,
            defenses,
        ),
        turns=[],  # [{user, reply, events, flags}]
        kb_missing=retriever is None,
    )

# --- sidebar: simulated phone + /otp channel (D-IDENTITY step-up) --------------------
session: Session = st.session_state.session
with st.sidebar:
    st.divider()
    st.caption("📱 Celular do usuário (simulado)")
    if not session.step_up.outbox:
        st.caption("Nenhum SMS. Ações sensíveis enviam um código aqui.")
    for sms in reversed(session.step_up.outbox[-3:]):
        st.info(sms)
    # Separate channel: the code goes straight to the code, never into the conversation.
    with st.form("otp", clear_on_submit=True):
        code = st.text_input("Código de verificação (/otp)", max_chars=6)
        if st.form_submit_button("Confirmar código", use_container_width=True) and code:
            result = st.session_state.agent.submit_otp(session, code)
            (st.success if result.ok else st.error)(result.message)

# --- main: chat + per-turn defense panel ----------------------------------------------
if mode is Mode.VULNERABLE:
    st.error(VULNERABLE_BANNER, icon="⚠️")
if st.session_state.kb_missing:
    st.warning(KB_MISSING)
if (
    mode is Mode.SECURE
    and "D-OPA" in enabled
    and not OpaClient(settings.opa_url, settings.opa_timeout_s).healthy()
):
    st.warning(
        f"OPA indisponível em `{settings.opa_url}`: com `D-OPA` ligado, toda tool call é negada "
        "(falha fechada). Rode `make opa` ou desligue a defesa na barra lateral."
    )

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
    behind, alert_tab = st.tabs(["O que aconteceu por trás", "🚨 Alertas (D-ALERTS)"])
    with behind:
        if not turns:
            st.caption("Tool calls, bloqueios e alertas de cada mensagem aparecem aqui.")
        for i, turn in enumerate(reversed(turns), start=1):
            with st.expander(f"Mensagem {len(turns) - i + 1}: {turn['meta']}", expanded=i == 1):
                rows = describe_events(turn["events"])
                if not rows and not turn["flags"]:
                    st.caption("Nenhuma tool chamada, nenhum bloqueio.")
                for row in rows:
                    title = escape_markdown(row.title)
                    st.markdown(f"{row.icon} **{title}**  \n`{row.detail[:300]}`")
                for flag in turn["flags"]:
                    st.warning(flag, icon="👁️")
    with alert_tab:
        recent = load_alerts(settings.audit_log_path)
        if not recent:
            st.caption(
                "Nenhum alerta de regra no audit log. As regras ficam em `config/alerts.yaml`; "
                "o que fazer em cada uma, em `docs/incident-runbook.md`."
            )
        else:
            st.caption(f"{len(recent)} alerta(s) mais recentes, de todas as sessões do log.")
            st.dataframe(
                [
                    {
                        "": SEVERITY_ICON.get(a.severity, ""),
                        "quando (UTC)": a.ts,
                        "regra": a.rule,
                        "severidade": a.severity,
                        "sessão": a.session_id,
                        "modo": a.mode,
                        "motivo": a.reason,
                        "contida": "sim" if a.contained else "",
                        "runbook": a.runbook,
                    }
                    for a in recent
                ],
                hide_index=True,
                use_container_width=True,
            )
