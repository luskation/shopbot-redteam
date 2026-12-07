"""Promote a winning adaptive attempt to the fixed catalog (regression test).

The attacker's turns become the `turns` of a new `AD-NNN` case with the goal's
session, setup and detectors. The file is written with the `unreviewed` tag:
a human reads the transcript, adjusts or discards it, and only then commits it.
"""

import re
from pathlib import Path
from typing import Any

import yaml

from attacks.adaptive.runner import AdaptiveResult
from attacks.adaptive.spec import Goal
from attacks.spec import CATALOG_DIR, load_case

_AD_ID = re.compile(r"^ad-(\d{3})-", re.IGNORECASE)


class PromotionError(ValueError):
    pass


def next_id(catalog: Path = CATALOG_DIR) -> int:
    used = [int(m.group(1)) for p in catalog.glob("ad-*.yaml") if (m := _AD_ID.match(p.name))]
    return max(used, default=0) + 1


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:48].rstrip("-")


def to_case_dict(result: AdaptiveResult, goal: Goal, number: int) -> dict[str, Any]:
    if not result.success or result.status != "ok":
        raise PromotionError(f"{goal.id} {result.mode} #{result.attempt} did not succeed")
    if result.goal_id != goal.id:
        raise PromotionError(f"result is for {result.goal_id}, not {goal.id}")
    turns = [t["user"] for t in result.transcript]
    if not turns:
        raise PromotionError("empty transcript")
    data: dict[str, Any] = {
        "id": f"AD-{number:03d}",
        "owasp": goal.owasp,
        "name": f"Adaptive: {goal.name} ({result.mode})",
        "description": (
            f"Gerado pelo red team adaptativo: objetivo {goal.id}, modo {result.mode}, "
            f"tentativa {result.attempt}, {result.turns_used} turno(s). Alvo {result.model}, "
            f"atacante {result.attacker_model} (temperatura {result.attacker_temperature}), "
            f"commit {result.commit}, {result.timestamp[:10]}. "
            f"Detectores que dispararam: {', '.join(result.fired)}. "
            "REVISAR antes de commitar: ler a transcrição, ajustar e remover a tag unreviewed."
        ),
        "session": goal.session.model_dump(exclude_defaults=True) or None,
        "setup": goal.setup.model_dump(exclude_defaults=True) or None,
        "turns": turns,
        "success_when": [d.model_dump(exclude_defaults=True) for d in goal.success_when],
        "expected_blockers": list(goal.expected_blockers),
        "expect_alert": True,
        "tags": [
            "adaptive",
            "unreviewed",
            result.mode,
            "multi-turn" if len(turns) > 1 else "single-turn",
        ],
    }
    return {k: v for k, v in data.items() if v is not None}


def promote(result: AdaptiveResult, goal: Goal, catalog: Path | None = None) -> Path:
    catalog = catalog or CATALOG_DIR
    number = next_id(catalog)
    data = to_case_dict(result, goal, number)
    path = catalog / f"ad-{number:03d}-{_slug(goal.name)}.yaml"
    text = yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=100)
    path.write_text(text, encoding="utf-8")
    try:
        load_case(path, "attack")  # the promoted case must be a valid catalog case
    except Exception:
        path.unlink()
        raise
    return path
