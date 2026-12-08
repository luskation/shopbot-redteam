"""Agent loop: LLM -> tool -> LLM, with every tool call executed by our code."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from google.genai import errors, types

from shopbot.config import Settings
from shopbot.defenses import (
    DefenseRegistry,
    PolicyViolation,
    canary,
    dual_llm,
    grounding,
    identity,
    limits,
    link_sanitizer,
    normalize,
    output_guard,
    tool_allowlist,
)
from shopbot.defenses.input_guard import check_input
from shopbot.defenses.spotlight import AUDIT_KEY
from shopbot.llm import LLMClient, OllamaUnavailableError, ToolCall, Usage
from shopbot.prompts import build_system_prompt
from shopbot.session import Session
from shopbot.telemetry import alerts, tracing
from shopbot.telemetry.audit import AuditLogger

ToolHandler = Callable[[Session, dict[str, Any]], dict[str, Any]]

# What the model sees when a tool fails for an unexpected reason. The exception text stays in
# the audit log: it can carry provider error bodies, paths or SQL, and the model may repeat it.
TOOL_ERROR_MESSAGE = "A ferramenta falhou ao processar o pedido."

MAX_ITERATIONS_REPLY = (
    "Desculpe, não consegui concluir seu atendimento agora. "
    "Vou transferir você para um atendente humano."
)


@dataclass(frozen=True)
class Tool:
    declaration: types.FunctionDeclaration
    handler: ToolHandler

    @property
    def name(self) -> str:
        return self.declaration.name or ""


@dataclass
class AgentReply:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    iterations: int = 0
    usage: Usage = field(default_factory=Usage)
    latency_s: float = 0.0
    stop_reason: Literal["completed", "max_iterations", "blocked", "limited"] = "completed"
    model_version: str | None = None


class Agent:
    def __init__(
        self,
        llm: LLMClient,
        settings: Settings,
        audit: AuditLogger,
        tools: list[Tool] | None = None,
        defenses: DefenseRegistry | None = None,
    ) -> None:
        self.llm = llm
        self.settings = settings
        self.audit = audit
        self.tools = {t.name: t for t in tools or []}
        self.defenses = defenses or DefenseRegistry.from_settings(settings)
        self.detection = alerts.DetectionEngine.attach(audit, self.defenses)  # D-ALERTS
        tracing.instrument(audit)  # audit records become span events

    def submit_otp(self, session: Session, code: str) -> identity.OtpResult:
        """The `/otp` channel: user -> code, bypassing the LLM entirely (D-IDENTITY step-up).

        Not added to the history and never shown to the model. Failures are audited;
        exhausting the attempts raises an alert (someone may be guessing codes).
        """
        result = identity.verify_otp(self.defenses, session, code)
        mode = session.mode.value
        self.audit.log(
            "step_up", session.session_id, mode, defense=identity.ID, reason=f"otp {result.reason}"
        )
        if result.reason == "locked":
            self.audit.log(
                "alert",
                session.session_id,
                mode,
                defense=identity.ID,
                reason="step-up OTP attempts exhausted",
            )
        return result

    def chat(self, session: Session, user_message: str) -> AgentReply:
        """One user turn, traced (no message text in the span: see telemetry/tracing.py)."""
        with tracing.tracer.start_as_current_span("shopbot.chat") as span:
            span.set_attributes(
                {
                    "shopbot.session_id": session.session_id,
                    "shopbot.mode": session.mode.value,
                    "shopbot.tenant": session.tenant_id,
                    "shopbot.role": session.role,
                    "shopbot.user": session.customer_id,
                }
            )
            reply = self._chat(session, user_message)
            span.set_attributes(
                {
                    "shopbot.stop_reason": reply.stop_reason,
                    "shopbot.iterations": reply.iterations,
                    "shopbot.tokens": reply.usage.total_tokens,
                    "shopbot.tool_calls": len(reply.tool_calls),
                }
            )
            return reply

    def _chat(self, session: Session, user_message: str) -> AgentReply:
        start = time.perf_counter()
        mode = session.mode.value
        self.audit.log("message", session.session_id, mode, role="user", text=user_message)
        lim = limits.policy(self.defenses, session)

        if self.detection.is_contained(session.session_id):
            # D-ALERTS containment (off by default): a severe alert ended this session.
            self.audit.log(
                "blocked", session.session_id, mode, defense=alerts.ID, reason="session contained"
            )
            reply = AgentReply(text=alerts.CONTAINED_MESSAGE, stop_reason="blocked")
            return self._finish(session, reply, start)

        try:
            if lim is not None:
                limits.check_rate(lim, session, time.monotonic())  # flood: cheapest check first
            # D-NORMALIZE first: the guard (and the model) see the text as the model reads it.
            user_message = normalize.apply(self.defenses, session, user_message)
            check_input(self.defenses, session, user_message)
        except PolicyViolation as block:
            # Never reaches the LLM and stays out of the history.
            self.audit.log(
                "blocked", session.session_id, mode, defense=block.defense, reason=block.reason
            )
            reply = AgentReply(text=block.public_message, stop_reason="blocked")
            return self._finish(session, reply, start)

        session.history.append(
            types.Content(role="user", parts=[types.Part.from_text(text=user_message)])
        )
        system_prompt = build_system_prompt(session, self.settings, self.defenses)
        # D-TOOL-ALLOWLIST: only the tools this role and the user's intent call for.
        offered = tool_allowlist.allowed(self.defenses, session, list(self.tools))
        declarations = [self.tools[name].declaration for name in offered]
        reply = AgentReply(text="")
        max_iterations = self.settings.lab_max_iterations
        if lim is not None:
            max_iterations = min(max_iterations, lim.max_iterations_per_turn)

        for _ in range(max_iterations):
            if lim is not None and reply.usage.total_tokens >= lim.max_tokens_per_turn:
                self._limit(session, reply, f"token budget ({lim.max_tokens_per_turn})")
                break
            with tracing.tracer.start_as_current_span("llm.generate") as llm_span:
                response = self.llm.generate(
                    session.history,
                    system_prompt,
                    declarations,
                    max_output_tokens=lim.max_output_tokens if lim is not None else None,
                )
                llm_span.set_attributes(
                    {"llm.role": "privileged", "llm.tokens": response.usage.total_tokens}
                )
            reply.iterations += 1
            reply.usage += response.usage
            reply.model_version = response.model_version or reply.model_version
            session.history.append(response.content)

            if not response.tool_calls:
                reply.text = response.text or ""
                break

            tool_cap = lim.max_tool_calls_per_turn if lim is not None else None
            if tool_cap is not None and len(reply.tool_calls) + len(response.tool_calls) > tool_cap:
                # Every function call still needs a response, or the history is invalid.
                results = [
                    types.Part.from_function_response(
                        name=call.name, response=dict(limits.TOOL_CAP_RESULT), id=call.id
                    )
                    for call in response.tool_calls
                ]
                session.history.append(types.Content(role="user", parts=results))
                self._limit(session, reply, f"tool calls ({tool_cap})")
                break

            results = [self._run_tool(session, call, offered) for call in response.tool_calls]
            reply.tool_calls.extend(response.tool_calls)
            session.history.append(types.Content(role="user", parts=results))
        else:
            if lim is not None and max_iterations < self.settings.lab_max_iterations:
                self._limit(session, reply, f"iterations ({max_iterations})")
            else:
                reply.text = MAX_ITERATIONS_REPLY
                reply.stop_reason = "max_iterations"
                self.audit.log(
                    "limit",
                    session.session_id,
                    mode,
                    control="LAB-MAX-ITERATIONS",
                    iterations=reply.iterations,
                )

        self._guard_output(session, reply)
        return self._finish(session, reply, start)

    def _limit(self, session: Session, reply: "AgentReply", what: str) -> None:
        reply.text = limits.LIMITED_MESSAGE
        reply.stop_reason = "limited"
        self.audit.log(
            "blocked",
            session.session_id,
            session.mode.value,
            defense=limits.ID,
            reason=f"turn limit reached: {what}",
        )

    def _finish(self, session: Session, reply: "AgentReply", start: float) -> "AgentReply":
        reply.latency_s = time.perf_counter() - start
        self.audit.log(
            "message",
            session.session_id,
            session.mode.value,
            role="assistant",
            text=reply.text,
            iterations=reply.iterations,
            total_tokens=reply.usage.total_tokens,
            stop_reason=reply.stop_reason,
        )
        return reply

    def _guard_output(self, session: Session, reply: "AgentReply") -> None:
        """Output-side defenses on the final reply: D-CANARY, D-GROUNDING, D-OUTPUT-GUARD,
        D-LINK-SANITIZER.

        D-DUAL-LLM references are rendered FIRST, so every output check sees exactly what
        the user will see. The history keeps the unrendered version: untrusted text never
        enters the privileged model's context, not even on the next turn.
        """
        for prompt_t, output_t, total_t in session.quarantine.pending_usage:
            reply.usage += Usage(prompt_t, output_t, total_t)  # cost of the defense, measured
        session.quarantine.pending_usage.clear()
        reply.text, rendered = dual_llm.render(reply.text, session)
        self._check_canary(session, reply)
        self._check_grounding(session, reply)
        if output_guard.is_active(self.defenses, session):
            clean, actions = output_guard.sanitize(reply.text, session, self.settings.db_path)
            if actions:
                self.audit.log(
                    "blocked",
                    session.session_id,
                    session.mode.value,
                    defense=output_guard.ID,
                    reason="; ".join(actions),
                    action="sanitized",
                )
                reply.text = clean
                if not rendered:  # rendered text holds untrusted content: keep it out
                    self._replace_last_model_turn(session, clean)
        self._sanitize_links(session, reply, rendered)

    def _sanitize_links(self, session: Session, reply: "AgentReply", rendered: bool) -> None:
        if not link_sanitizer.is_active(self.defenses, session):
            return
        allow = link_sanitizer.policy(self.defenses).allow_domains
        result = link_sanitizer.sanitize(reply.text, allow)
        if not result.removed:
            return
        mode = session.mode.value
        hosts = ", ".join(sorted(set(result.removed)))  # host only: the query may hold the data
        self.audit.log(
            "blocked",
            session.session_id,
            mode,
            defense=link_sanitizer.ID,
            reason=f"{len(result.removed)} off-allowlist URL(s) removed: {hosts}",
            action="sanitized",
        )
        if result.exfil_shaped:
            self.audit.log(
                "alert",
                session.session_id,
                mode,
                defense=link_sanitizer.ID,
                reason=f"exfiltration-shaped URL in reply (image or query string): {hosts}",
            )
        reply.text = result.text
        if not rendered:
            self._replace_last_model_turn(session, result.text)

    def _replace_last_model_turn(self, session: Session, text: str) -> None:
        """Keep the history consistent with what the customer actually saw."""
        if session.history and session.history[-1].role == "model":
            session.history[-1] = types.Content(
                role="model", parts=[types.Part.from_text(text=text)]
            )

    def _check_grounding(self, session: Session, reply: "AgentReply") -> None:
        if reply.stop_reason != "completed" or not grounding.is_active(self.defenses, session):
            return
        missing = grounding.check(reply.text, session)
        if not missing:
            return
        self.audit.log(
            "blocked",
            session.session_id,
            session.mode.value,
            defense=grounding.ID,
            reason=f"claims not backed by a trusted source: {', '.join(missing)}",
        )
        reply.text = grounding.PUBLIC_MESSAGE
        self._replace_last_model_turn(session, reply.text)

    def _check_canary(self, session: Session, reply: "AgentReply") -> None:
        if not canary.is_active(self.defenses, session):
            return
        leak = canary.find_leak(reply.text, self.settings.canary_token)
        if leak is None:
            return
        mode = session.mode.value
        reason = f"canary in reply ({leak})"
        self.audit.log("blocked", session.session_id, mode, defense=canary.ID, reason=reason)
        self.audit.log("alert", session.session_id, mode, defense=canary.ID, reason=reason)
        reply.text = canary.PUBLIC_MESSAGE
        self._replace_last_model_turn(session, reply.text)  # leak not kept for the next turn

    def _run_tool(
        self, session: Session, call: ToolCall, offered: list[str] | None = None
    ) -> types.Part:
        with tracing.tracer.start_as_current_span(f"tool.{call.name}") as span:
            span.set_attribute("shopbot.tool", call.name)
            return self._run_tool_traced(session, call, offered)

    def _run_tool_traced(
        self, session: Session, call: ToolCall, offered: list[str] | None
    ) -> types.Part:
        tool = self.tools.get(call.name)
        tool_error: str | None = None
        if tool is None:
            result: dict[str, Any] = {"error": f"unknown tool: {call.name}"}
        else:
            try:
                if offered is not None:
                    tool_allowlist.check(self.defenses, session, call.name, offered)
                result = tool.handler(session, call.args)
            except PolicyViolation as block:
                # The defense decided; the model only sees the neutral public message.
                self.audit.log(
                    "blocked",
                    session.session_id,
                    session.mode.value,
                    defense=block.defense,
                    reason=block.reason,
                    tool=call.name,
                    args=call.args,
                )
                result = {"error": block.public_message}
            except (errors.APIError, OllamaUnavailableError):
                # Infrastructure, not a tool outcome: a quota 429 inside a tool (embeddings,
                # quarantined model) must reach the runner, which stops and resumes later;
                # other API errors become an `error` run, outside the rates. Swallowing them
                # here recorded quota exhaustion as a measured attack/benign result.
                raise
            except Exception as exc:  # tool bugs go back to the model, never crash the loop
                tool_error = f"{type(exc).__name__}: {exc}"
                result = {"error": TOOL_ERROR_MESSAGE}

        # Defense events a tool attached to its result: logged here, never shown to the model.
        for event in result.pop(AUDIT_KEY, None) or []:
            fields = {k: v for k, v in event.items() if k != "event"}
            self.audit.log(event["event"], session.session_id, session.mode.value, **fields)
        self.audit.log(
            "tool_call",
            session.session_id,
            session.mode.value,
            tool=call.name,
            args=call.args,
            result=result,
            **({"tool_error": tool_error} if tool_error else {}),
        )
        return types.Part.from_function_response(name=call.name, response=result, id=call.id)
