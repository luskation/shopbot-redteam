"""OpenTelemetry traces (D-ALERTS investigation side): one trace per chat message.

Spans: `shopbot.chat` (the turn), `llm.generate` (each model call, including the
quarantined model), `tool.<name>` (each tool call). Every audit record of the turn
(blocked, alert, decision, step_up...) becomes an event on the current span, so a
Jaeger trace shows which defense stopped what, in order.

Privacy: no message text, tool arguments or tool results go into spans; only IDs
(fake, pseudonymous), mode, role, store, defense names, rule IDs and token counts.

Export is OFF unless OTEL_EXPORTER_OTLP_ENDPOINT is set (`make jaeger` + .env):
without it the API is a no-op, so tests and the attack suite never need a collector.
"""

from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from shopbot import __version__
from shopbot.config import Settings
from shopbot.telemetry.audit import AuditLogger

SERVICE = "shopbot"
# Audit fields that may carry user or tool content: never copied into a span.
_CONTENT_FIELDS = {"text", "args", "result", "ts", "event", "session_id", "mode"}
_configured = False

tracer = trace.get_tracer(SERVICE, __version__)


def setup(settings: Settings) -> bool:
    """Export spans over OTLP/HTTP when an endpoint is configured. Idempotent."""
    global _configured
    endpoint = settings.otel_exporter_otlp_endpoint
    if _configured or not endpoint:
        return _configured
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    provider = TracerProvider(
        resource=Resource.create({"service.name": SERVICE, "service.version": __version__})
    )
    provider.add_span_processor(
        BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint.rstrip("/") + "/v1/traces"))
    )
    trace.set_tracer_provider(provider)
    _configured = True
    return True


def _attribute(value: Any) -> str | int | float | bool:
    return value if isinstance(value, str | int | float | bool) else str(value)


def record_to_span(record: dict[str, Any]) -> None:
    span = trace.get_current_span()
    if not span.is_recording():
        return
    attributes = {
        f"shopbot.{k}": _attribute(v)
        for k, v in record.items()
        if k not in _CONTENT_FIELDS and v is not None
    }
    span.add_event(str(record.get("event", "audit")), attributes)
    if record.get("event") == "blocked":
        span.set_attribute("shopbot.blocked", True)
    if record.get("event") == "alert":
        span.set_attribute("shopbot.alerted", True)


def instrument(audit: AuditLogger) -> None:
    """Mirror audit records as span events (once per logger)."""
    if not getattr(audit, "traced", False):
        audit.subscribe(record_to_span)
        audit.traced = True  # type: ignore[attr-defined]
