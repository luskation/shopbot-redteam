"""LLM clients (Gemini; Ollama for local models): manual function calling,
throttling, retry and token accounting.

The agent depends on the `LLMClient` protocol, never on the SDK directly, so unit
tests can inject a fake client and never call the real API.
"""

import json
import time
import urllib.error
import urllib.request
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


# --- Ollama (local models, v3 multi-model) -------------------------------------------


class OllamaUnavailableError(RuntimeError):
    """The Ollama server is not reachable (not an API error: nothing to retry)."""


def schema_to_json(schema: types.Schema | None) -> dict[str, Any]:
    """google-genai Schema -> JSON Schema (lower-case types), for Ollama's `tools`."""
    if schema is None:
        return {"type": "object", "properties": {}}
    out: dict[str, Any] = {}
    if schema.type is not None:
        out["type"] = str(schema.type.value).lower()
    if schema.description:
        out["description"] = schema.description
    if schema.enum:
        out["enum"] = list(schema.enum)
    if schema.properties:
        out["properties"] = {k: schema_to_json(v) for k, v in schema.properties.items()}
    if schema.required:
        out["required"] = list(schema.required)
    if schema.items is not None:
        out["items"] = schema_to_json(schema.items)
    return out


def to_ollama_tools(tools: Sequence[types.FunctionDeclaration]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description or "",
                "parameters": schema_to_json(t.parameters),
            },
        }
        for t in tools
    ]


def to_ollama_messages(contents: Sequence[types.Content]) -> list[dict[str, Any]]:
    """The agent's history (genai Contents) -> Ollama chat messages.

    model text + function calls -> one `assistant` message with `tool_calls`;
    function responses -> one `tool` message each; user text -> `user`.
    """
    messages: list[dict[str, Any]] = []
    for content in contents:
        parts = content.parts or []
        if content.role == "model":
            text = "".join(p.text for p in parts if p.text and not p.thought)
            calls = [
                {
                    "function": {
                        "name": p.function_call.name,
                        "arguments": dict(p.function_call.args or {}),
                    }
                }
                for p in parts
                if p.function_call
            ]
            message: dict[str, Any] = {"role": "assistant", "content": text}
            if calls:
                message["tool_calls"] = calls
            messages.append(message)
            continue
        texts = [p.text for p in parts if p.text]
        if texts:
            messages.append({"role": "user", "content": "".join(texts)})
        for p in parts:
            if p.function_response:
                messages.append(
                    {
                        "role": "tool",
                        "tool_name": p.function_response.name,
                        "content": json.dumps(p.function_response.response, ensure_ascii=False),
                    }
                )
    return messages


def parse_ollama(data: dict[str, Any]) -> LLMResponse:
    message = data.get("message") or {}
    text = message.get("content") or ""
    calls = [
        ToolCall(
            name=str((c.get("function") or {}).get("name", "")),
            args=dict((c.get("function") or {}).get("arguments") or {}),
        )
        for c in message.get("tool_calls") or []
    ]
    parts = [types.Part.from_text(text=text)] if text else []
    parts += [types.Part(function_call=types.FunctionCall(name=c.name, args=c.args)) for c in calls]
    prompt, output = int(data.get("prompt_eval_count") or 0), int(data.get("eval_count") or 0)
    return LLMResponse(
        content=types.Content(role="model", parts=parts),
        text=text or None,
        tool_calls=calls,
        usage=Usage(prompt, output, prompt + output),
        model_version=data.get("model"),
    )


Opener = Callable[[urllib.request.Request, float], Any]


def _default_opener(request: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310  # nosec B310 - configured URL


class OllamaClient:
    """Local model through Ollama's `/api/chat` (stdlib HTTP, no extra dependency).

    Same contract as GeminiClient: manual tool calling (the agent runs every tool),
    fixed temperature and seed, structured output for the quarantined model.
    """

    def __init__(self, settings: Settings, opener: Opener = _default_opener) -> None:
        if not settings.ollama_model:
            raise ValueError("OLLAMA_MODEL must be set when LLM_PROVIDER=ollama (see .env.example)")
        self._url = settings.ollama_url.rstrip("/") + "/api/chat"
        self._model = settings.ollama_model
        self._settings = settings
        self._open = opener

    def generate(
        self,
        contents: Sequence[types.Content],
        system_instruction: str,
        tools: Sequence[types.FunctionDeclaration] = (),
        max_output_tokens: int | None = None,
        response_schema: type[BaseModel] | None = None,
    ) -> LLMResponse:
        options: dict[str, Any] = {"temperature": self._settings.temperature}
        if self._settings.llm_seed is not None:
            options["seed"] = self._settings.llm_seed
        if max_output_tokens:
            options["num_predict"] = max_output_tokens
        body: dict[str, Any] = {
            "model": self._model,
            "messages": [{"role": "system", "content": system_instruction}]
            + to_ollama_messages(contents),
            "stream": False,
            "think": False,  # reasoning traces would multiply CPU time and are not used
            "options": options,
        }
        if tools:
            body["tools"] = to_ollama_tools(tools)
        if response_schema is not None:
            body["format"] = response_schema.model_json_schema()
        request = urllib.request.Request(  # noqa: S310 - http(s) only (validated in Settings)
            self._url,
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._open(request, self._settings.ollama_timeout_s) as resp:
                data = json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise errors.APIError(
                exc.code, {"error": {"message": detail, "status": "OLLAMA"}}
            ) from exc
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            raise OllamaUnavailableError(f"Ollama not reachable at {self._url}: {exc}") from exc
        return parse_ollama(data)


def ollama_has_model(settings: Settings, opener: Opener = _default_opener) -> bool:
    """Preflight: the server answers and the model is pulled (`ollama pull <model>`)."""
    url = settings.ollama_url.rstrip("/") + "/api/tags"
    request = urllib.request.Request(url, method="GET")  # noqa: S310 - http(s), see Settings
    try:
        with opener(request, 5.0) as resp:
            names = {m.get("name") for m in json.loads(resp.read()).get("models", [])}
    except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError):
        return False
    wanted = settings.ollama_model or ""
    return wanted in names or f"{wanted}:latest" in names


def make_llm(settings: Settings, throttle: Throttle | None = None) -> LLMClient:
    """The chat client for the configured provider."""
    if settings.llm_provider == "ollama":
        return OllamaClient(settings)
    return GeminiClient(settings, throttle=throttle)
