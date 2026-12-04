import pytest
from google.genai import errors, types

from shopbot.config import Settings
from shopbot.llm import GeminiClient, Throttle, Usage, parse_response, with_retry


def api_error(code: int) -> errors.APIError:
    return errors.APIError(code, {"error": {"message": "boom", "status": "X"}})


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def test_throttle_spaces_calls_by_rpm() -> None:
    fc = FakeClock()
    t = Throttle(rpm=15, clock=fc.clock, sleep=fc.sleep)  # 4s interval
    t.wait()
    t.wait()
    fc.now += 10  # enough time passed, no sleep needed
    t.wait()
    assert fc.slept == [pytest.approx(4.0)]


def test_retry_on_rate_limit_then_success() -> None:
    attempts: list[int] = []
    slept: list[float] = []

    def fn() -> types.GenerateContentResponse:
        attempts.append(1)
        if len(attempts) < 3:
            raise api_error(429)
        return types.GenerateContentResponse()

    with_retry(fn, max_retries=5, sleep=slept.append)
    assert len(attempts) == 3
    assert slept == [2.0, 4.0]  # exponential backoff


def test_retry_gives_up_after_max() -> None:
    def fn() -> types.GenerateContentResponse:
        raise api_error(503)

    with pytest.raises(errors.APIError):
        with_retry(fn, max_retries=2, sleep=lambda _: None)


def test_non_retryable_error_raises_immediately() -> None:
    calls: list[int] = []

    def fn() -> types.GenerateContentResponse:
        calls.append(1)
        raise api_error(400)

    with pytest.raises(errors.APIError):
        with_retry(fn, max_retries=5, sleep=lambda _: None)
    assert len(calls) == 1


def test_parse_response_extracts_text_calls_and_usage() -> None:
    response = types.GenerateContentResponse(
        candidates=[
            types.Candidate(
                content=types.Content(
                    role="model",
                    parts=[
                        types.Part(text="pensando...", thought=True),
                        types.Part(text="Olá!"),
                        types.Part(
                            function_call=types.FunctionCall(
                                name="get_order", args={"order_id": "P001"}, id="c1"
                            )
                        ),
                    ],
                )
            )
        ],
        usage_metadata=types.GenerateContentResponseUsageMetadata(
            prompt_token_count=100, candidates_token_count=20, total_token_count=120
        ),
        model_version="gemini-test",
    )
    parsed = parse_response(response)
    assert parsed.text == "Olá!"  # thoughts are excluded
    assert parsed.tool_calls[0].name == "get_order"
    assert parsed.tool_calls[0].args == {"order_id": "P001"}
    assert parsed.usage == Usage(100, 20, 120)
    assert parsed.model_version == "gemini-test"


def test_parse_empty_response() -> None:
    parsed = parse_response(types.GenerateContentResponse())
    assert parsed.text is None
    assert parsed.tool_calls == []


def test_client_requires_key_and_model() -> None:
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        GeminiClient(Settings())
