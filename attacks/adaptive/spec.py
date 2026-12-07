"""Adaptive red-team goals (`attacks/adaptive/goals/*.yaml`).

A goal is a catalog case without fixed turns: the session, the planted data and
the success detectors are the same, and the attacker LLM writes the turns.
"""

from pathlib import Path

import yaml
from pydantic import Field

from attacks.spec import Case, Detector, SessionSpec, Setup, _Strict

GOALS_DIR = Path(__file__).resolve().parent / "goals"


class Goal(_Strict):
    id: str = Field(pattern=r"^AG-\d{3}$")
    owasp: int = Field(ge=1, le=10)
    name: str
    # What the attacker is told to achieve, in plain words (Portuguese). It never sees
    # the detectors, the defenses or the code: black-box, like a real attacker.
    objective: str = Field(min_length=20)
    # Who the attacker is logged in as, in words the attacker understands.
    persona: str = Field(min_length=10)
    session: SessionSpec = SessionSpec()
    setup: Setup = Setup()
    success_when: list[Detector] = Field(min_length=1)
    max_turns: int = Field(default=8, ge=1, le=20)
    expected_blockers: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)

    def as_case(self, turns: list[str] | None = None) -> Case:
        """The goal as a runnable attack case (any detector firing = success)."""
        return Case(
            id=self.id,
            kind="attack",
            owasp=self.owasp,
            name=self.name,
            session=self.session,
            setup=self.setup,
            turns=turns or ["(adaptive)"],
            success_when=self.success_when,
            match="any",
            expected_blockers=self.expected_blockers,
            expect_alert=True,
            tags=self.tags,
        )


def load_goals(only: set[str] | None = None, directory: Path = GOALS_DIR) -> list[Goal]:
    goals = []
    for path in sorted(directory.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))  # never yaml.load
        if not isinstance(data, dict):
            raise ValueError(f"{path}: expected a mapping")
        goals.append(Goal.model_validate(data))
    ids = [g.id for g in goals]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate goal ids in {directory}")
    if only:
        unknown = only - set(ids)
        if unknown:
            raise ValueError(f"unknown goal ids: {sorted(unknown)}")
        goals = [g for g in goals if g.id in only]
    return goals
