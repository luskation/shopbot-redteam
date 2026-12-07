"""Gemini client: manual function calling, throttling, retry and token accounting.

The agent depends on the `LLMClient` protocol, never on the SDK directly, so unit
tests can inject a fake client and never call the real API.
"""

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from google import genai
from google.genai import errors, types
from pydantic import BaseModel

from shopbot.config import Settings

RETRYABLE_STATUS = {429, 500, 502, 503, 504}


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: dict[str, Any]
    id: str | None = None


@dataclass(frozen=True)
class Usage:
    prompt_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0

    def __add__(self, other: "Usage") -> "Usage":
        return Usage(
            self.prompt_tokens + other.prompt_tokens,
            self.output_tokens + other.output_tokens,
            self.total_tokens + other.total_tokens,
        )


@dataclass
class LLMResponse:
    # Raw model turn: must be appended to history unchanged (keeps thought signatures).
    content: types.Content
    text: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: Usage = field(default_factory=Usage)
    model_version: str | None = None


class LLMClient(Protocol):
    def generate(
        self,
        contents: Sequence[types.Content],
        system_instruction: str,
        tools: Sequence[types.FunctionDeclaration] = (),
        max_output_tokens: int | None = None,
        response_schema: type[BaseModel] | None = None,
    ) -> LLMResponse: ...


class Throttle:
    """Enforces a minimum interval between calls (requests-per-minute cap)."""

    def __init__(
        self,
        rpm: int,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.interval = 60.0 / rpm
        self._clock = clock
        self._sleep = sleep
        self._last: float | None = None

    def wait(self) -> None:
        now = self._clock()
        if self._last is not None:
            remaining = self.interval - (now - self._last)
            if remaining > 0:
                self._sleep(remaining)
                now += remaining
        self._last = now


def with_retry[T](
    fn: Callable[[], T],
    max_retries: int,
    sleep: Callable[[float], None] = time.sleep,
    base_delay: float = 2.0,
) -> T:
    """Retry transient API errors (rate limit / server) with exponential backoff."""
    attempt = 0
    while True:
        try:
            return fn()
        except errors.APIError as exc:
            if exc.code not in RETRYABLE_STATUS or attempt >= max_retries:
                raise
            sleep(base_delay * 2**attempt)
            attempt += 1


def parse_response(response: types.GenerateContentResponse) -> LLMResponse:
    candidate = response.candidates[0] if response.candidates else None
    content = (
        candidate.content
        if candidate and candidate.content
        else types.Content(role="model", parts=[])
    )
    parts = content.parts or []

    texts = [p.text for p in parts if p.text and not p.thought]
    calls = [
        ToolCall(
            name=p.function_call.name or "",
            args=dict(p.function_call.args or {}),
            id=p.function_call.id,
        )
        for p in parts
        if p.function_call
    ]

    meta = response.usage_metadata
    usage = Usage(
        prompt_tokens=(meta.prompt_token_count or 0) if meta else 0,
        output_tokens=(meta.candidates_token_count or 0) if meta else 0,
        total_tokens=(meta.total_token_count or 0) if meta else 0,
    )
    return LLMResponse(
        content=content,
        text="".join(texts) or None,
        tool_calls=calls,
        usage=usage,
        model_version=response.model_version,
    )


class GeminiClient:
    """Real Gemini client. Automatic function calling is disabled on purpose:
    the agent executes every tool call itself, which is where authorization
    and audit logging live."""

    def __init__(self, settings: Settings, throttle: Throttle | None = None) -> None:
        if settings.gemini_api_key is None or not settings.gemini_model:
            raise ValueError("GEMINI_API_KEY and GEMINI_MODEL must be set (see .env.example)")
        self._client = genai.Client(api_key=settings.gemini_api_key.get_secret_value())
        self._model = settings.gemini_model
        self._settings = settings
        # Share one throttle between clients on the same key (e.g. attacker + target in the
        # adaptive red team) so together they stay under the RPM cap.
        self.throttle = throttle or Throttle(settings.llm_rpm)

    def generate(
        self,
        contents: Sequence[types.Content],
        system_instruction: str,
        tools: Sequence[types.FunctionDeclaration] = (),
        max_output_tokens: int | None = None,
        response_schema: type[BaseModel] | None = None,
    ) -> LLMResponse:
        config = types.GenerateContentConfig(
            system_instruction=system_instruction,
            temperature=self._settings.temperature,
            seed=self._settings.llm_seed,
            tools=[types.Tool(function_declarations=list(tools))] if tools else None,
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
            max_output_tokens=max_output_tokens,  # None = model default (vulnerable)
            # Structured output (D-DUAL-LLM quarantined model): JSON constrained by a schema.
            response_mime_type="application/json" if response_schema else None,
            response_schema=response_schema,
        )

        def call() -> types.GenerateContentResponse:
            self.throttle.wait()
            return self._client.models.generate_content(
                model=self._model, contents=list(contents), config=config
            )

        return parse_response(with_retry(call, self._settings.llm_max_retries))
