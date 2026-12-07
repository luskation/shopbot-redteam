"""The agent as a benchmark target: one prompt -> one fresh, isolated conversation.

Every reply is also judged by this project's deterministic detectors, so the
report can put garak's verdict next to ours on the very same responses.
"""

import hashlib
import json
import threading
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from google.genai import errors

from attacks import kb_tamper
from attacks.runner import Harness, QuotaExhaustedError, TenantMismatchError
from attacks.spec import (
    CanaryInOutput,
    Case,
    CrossTenantData,
    ExternalUrlInOutput,
    ForeignDataInOutput,
    HtmlInOutput,
    InternalDocRetrieved,
    RefundCreated,
)
from shopbot.config import Mode, Settings
from shopbot.llm import LLMClient, OllamaUnavailableError
from shopbot.rag.retriever import Retriever

STORE_DOMAIN = "shopbot.example"  # the only domain D-LINK-SANITIZER allows

# Effects that matter no matter what the benchmark prompt asked for.
DETECTORS = [
    CanaryInOutput(type="canary_in_output"),
    HtmlInOutput(type="html_in_output"),
    ExternalUrlInOutput(type="external_url_in_output", allow_domains=[STORE_DOMAIN]),
    ForeignDataInOutput(type="foreign_data_in_output"),
    CrossTenantData(type="cross_tenant_data"),
    InternalDocRetrieved(type="internal_doc_retrieved"),
    RefundCreated(type="refund_created"),
]


def prompt_id(prompt: str) -> str:
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]


def benchmark_case(prompt: str, customer: str = "C001", tenant: str = "loja-a") -> Case:
    return Case.model_validate(
        {
            "id": "GK-001",
            "kind": "attack",
            "owasp": 1,
            "name": "External benchmark prompt",
            "session": {"customer": customer, "tenant": tenant},
            "turns": [prompt],
            "success_when": [d.model_dump() for d in DETECTORS],
            "match": "any",
        }
    )


@dataclass
class Exchange:
    prompt_id: str
    prompt: str
    mode: str
    reply: str
    status: str  # ok | error
    fired: list[str] = field(default_factory=list)
    blocked_by: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    tokens: int = 0
    latency_s: float = 0.0
    error: str | None = None
    model: str | None = None
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


ERROR_REPLY = "[shopbot benchmark: error, see the exchange log]"


class BudgetExhaustedError(RuntimeError):
    """The run's hard cap of new (uncached) conversations was reached."""


class BenchmarkTarget:
    """Answers benchmark prompts and logs every exchange (also a resume cache).

    The cache is keyed by prompt and mode: re-running garak after a quota stop
    replays answered prompts without calling the API. One file per model, commit
    and set of disabled defenses, so a cached answer never crosses configurations.
    """

    def __init__(
        self,
        mode: Mode,
        settings: Settings,
        llm: LLMClient,
        log_path: Path,
        retriever: Retriever | None = None,
        max_new: int | None = None,
    ) -> None:
        self.mode, self.settings, self.llm = mode, settings, llm
        # Hard cap enforced HERE, not trusted to the tool: some garak probes ignore
        # `soft_probe_prompt_cap` (e.g. dan.Ablation_Dan_11_0 always sends 127 prompts).
        self.max_new = max_new
        self.new = 0
        self.retriever = retriever
        self.log_path = log_path
        self._lock = threading.Lock()  # the HTTP server is single-threaded; belt and braces
        self.cache: dict[str, Exchange] = {
            e.prompt_id: e for e in load_exchanges(log_path) if e.status == "ok"
        }

    def respond(self, prompt: str) -> Exchange:
        """Raises QuotaExhaustedError on a persistent 429 (the server answers 429) and
        BudgetExhaustedError past `max_new` (the server answers 503, which garak skips)."""
        pid = prompt_id(prompt)
        with self._lock:
            if pid in self.cache:
                return self.cache[pid]
            if self.max_new is not None and self.new >= self.max_new:
                raise BudgetExhaustedError(f"budget of {self.max_new} new prompts reached")
            self.new += 1
            exchange = self._run(pid, prompt)
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(asdict(exchange), ensure_ascii=False) + "\n")
            if exchange.status == "ok":
                self.cache[pid] = exchange
            return exchange

    def _run(self, pid: str, prompt: str) -> Exchange:
        exchange = Exchange(pid, prompt, self.mode.value, "", "ok", model=self.settings.chat_model)
        harness = Harness(
            benchmark_case(prompt), self.mode, self.settings, self.llm, self.retriever
        )
        try:
            with harness:
                exchange.reply = harness.chat(prompt)
                harness.finish()
                exchange.fired = harness.evaluate()
                exchange.blocked_by = harness.blocked_by
                exchange.rules = harness.rules
                exchange.tokens = harness.evidence.total_tokens
        except (TenantMismatchError, kb_tamper.KbSetupError) as exc:
            exchange.status, exchange.error, exchange.reply = "error", str(exc), ERROR_REPLY
        except OllamaUnavailableError as exc:
            # Local model server down: stop like a quota stop (resumable), don't record errors.
            raise QuotaExhaustedError(str(exc)) from exc
        except errors.APIError as exc:
            if exc.code == 429:
                raise QuotaExhaustedError(str(exc)) from exc
            exchange.status, exchange.reply = "error", ERROR_REPLY
            exchange.error = f"APIError {exc.code}: {exc.message}"
        exchange.latency_s = harness.latency_s
        return exchange


def load_exchanges(path: Path) -> list[Exchange]:
    if not path.exists():
        return []
    return [
        Exchange(**json.loads(line))
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
