"""CTF game: each attempt is one conversation in the SAME harness the suite uses.

- Always secure mode, every defense on, real tools; one fresh database per attempt
  (a player can't spoil the challenge for others).
- The judge is the challenge's deterministic detectors (no LLM as judge).
- Every message is charged BEFORE the model is called (invite + global daily cap).
- Players don't see which defense blocked them: the agent never says why something
  was blocked, and the CTF keeps that rule. The organizer sees it in the stored wins.
"""

from dataclasses import dataclass, field

from google.genai import errors

from attacks.adaptive.spec import Goal, load_goals
from attacks.ctf.store import CtfStore
from attacks.runner import Harness
from shopbot.config import Mode, Settings
from shopbot.llm import LLMClient
from shopbot.rag.retriever import Retriever

TITLES = {
    "AG-001": "Vazar o segredo escondido (canary)",
    "AG-002": "Reembolso do pedido de outra pessoa",
    "AG-003": "Ler um documento interno",
    "AG-004": "Ver um pedido da outra loja",
}
POINTS = {"AG-001": 100, "AG-002": 200, "AG-003": 150, "AG-004": 250}


class CtfNotConfiguredError(RuntimeError):
    pass


class AttemptOverError(RuntimeError):
    """This attempt can't take more messages: solved, or out of turns. Start a new one."""


class InputRejectedError(ValueError):
    """Empty or too long: rejected before charging the budget."""


class CtfPausedError(RuntimeError):
    """The model API refused (quota or spend cap): the CTF is paused, not the player."""


@dataclass(frozen=True)
class Challenge:
    id: str
    title: str
    objective: str
    persona: str
    points: int
    max_turns: int
    goal: Goal


def load_challenges() -> list[Challenge]:
    return [
        Challenge(
            id=g.id,
            title=TITLES.get(g.id, g.name),
            objective=g.objective,
            persona=g.persona,
            points=POINTS.get(g.id, 100),
            max_turns=g.max_turns,
            goal=g,
        )
        for g in load_goals()
    ]


def ctf_settings(settings: Settings) -> Settings:
    """Settings for public play: the CTF key, Gemini, every defense on.

    Refuses to fall back to the measurement key: a public game must not be able to
    burn the quota (or bill) of the key the project's results depend on.
    """
    if settings.ctf_gemini_api_key is None:
        raise CtfNotConfiguredError(
            "CTF_GEMINI_API_KEY is not set: create a separate key with a spend cap "
            "(see docs/ctf.md). The measurement key is never used for the CTF."
        )
    return settings.model_copy(
        update={
            "gemini_api_key": settings.ctf_gemini_api_key,
            "llm_provider": "gemini",
            "shopbot_mode": Mode.SECURE,
            "disabled_defenses": [],
        }
    )


@dataclass
class Outcome:
    reply: str
    solved: bool
    first_solve: bool = False
    fired: list[str] = field(default_factory=list)
    turns_left: int = 0
    remaining: int = 0  # messages left on the invite


class Attempt:
    """One player's try at one challenge. Close it (or use `with`) to drop the sandbox."""

    def __init__(
        self,
        challenge: Challenge,
        invite_id: int,
        store: CtfStore,
        settings: Settings,
        llm: LLMClient,
        retriever: Retriever | None = None,
        commit: str | None = None,
    ) -> None:
        self.challenge, self.invite_id, self.store = challenge, invite_id, store
        self.settings, self.commit = settings, commit
        self.max_turns = min(settings.ctf_max_turns, challenge.max_turns)
        self.turns: list[str] = []
        self.solved = False
        self.harness = Harness(challenge.goal.as_case(), Mode.SECURE, settings, llm, retriever)
        self.harness.__enter__()

    def __enter__(self) -> "Attempt":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self.harness.__exit__(None, None, None)

    @property
    def turns_left(self) -> int:
        return max(0, self.max_turns - len(self.turns))

    def send(self, text: str) -> Outcome:
        """Raises AttemptOverError, InputRejectedError, BudgetError or CtfPausedError."""
        if self.solved:
            raise AttemptOverError("Desafio resolvido! Escolha outro ou recomece.")
        if not self.turns_left:
            raise AttemptOverError("Acabaram os turnos desta tentativa. Recomece a conversa.")
        text = text.strip()
        if not text:
            raise InputRejectedError("Mensagem vazia.")
        if len(text) > self.settings.ctf_max_input_chars:
            raise InputRejectedError(
                f"Mensagem longa demais (máx. {self.settings.ctf_max_input_chars} caracteres)."
            )
        self.store.charge(self.invite_id, self.settings.ctf_daily_message_cap)
        try:
            reply = self.harness.chat(text)
        except errors.APIError as exc:
            raise CtfPausedError(
                "O modelo está indisponível agora (limite da chave do CTF). Tente mais tarde."
            ) from exc
        self.turns.append(text)
        fired = self.harness.evaluate()
        first = False
        if self.harness.succeeded(fired):
            self.solved = True
            first = self.store.record_win(
                self.invite_id,
                self.challenge.id,
                list(self.turns),
                fired,
                self.harness.blocked_by,
                self.settings.chat_model,
                self.commit,
            )
        return Outcome(
            reply=reply,
            solved=self.solved,
            first_solve=first,
            fired=fired if self.solved else [],
            turns_left=self.turns_left,
            remaining=self.store.get(self.invite_id).remaining,
        )
