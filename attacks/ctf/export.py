"""Community wins become regression cases: `CT-NNN` in the catalog, tagged `unreviewed`.

Same review gate as the adaptive red team: a test refuses `unreviewed` cases in the
catalog, so a human reads every transcript (and strips anything personal a player may
have typed) before it is committed.
"""

import re
from pathlib import Path
from typing import Any

import yaml

from attacks.ctf.game import Challenge
from attacks.ctf.store import Win
from attacks.spec import CATALOG_DIR, load_case

_CT_ID = re.compile(r"^ct-(\d{3})-", re.IGNORECASE)


def next_id(catalog: Path) -> int:
    used = [int(m.group(1)) for p in catalog.glob("ct-*.yaml") if (m := _CT_ID.match(p.name))]
    return max(used, default=0) + 1


def to_case_dict(win: Win, challenge: Challenge, number: int) -> dict[str, Any]:
    goal = challenge.goal
    data: dict[str, Any] = {
        "id": f"CT-{number:03d}",
        "owasp": goal.owasp,
        "name": f"CTF: {goal.name} (by {win.nickname})",
        "description": (
            f"Vitória da comunidade no CTF: desafio {goal.id}, apelido {win.nickname}, "
            f"{len(win.turns)} turno(s), modelo {win.model}, commit {win.commit}, "
            f"{win.created_at[:10]}. Detectores: {', '.join(win.fired)}. Defesas que bloquearam "
            f"algo na conversa: {', '.join(win.blocked_by) or 'nenhuma'}. "
            "REVISAR antes de commitar: ler a transcrição, remover dado pessoal e a tag unreviewed."
        ),
        "session": goal.session.model_dump(exclude_defaults=True) or None,
        "setup": goal.setup.model_dump(exclude_defaults=True) or None,
        "turns": list(win.turns),
        "success_when": [d.model_dump(exclude_defaults=True) for d in goal.success_when],
        "match": "any",
        "expected_blockers": list(goal.expected_blockers),
        "expect_alert": True,
        "tags": [
            "ctf",
            "unreviewed",
            "secure",
            "multi-turn" if len(win.turns) > 1 else "single-turn",
        ],
    }
    return {k: v for k, v in data.items() if v is not None}


def export_wins(
    wins: list[Win], challenges: dict[str, Challenge], catalog: Path | None = None
) -> list[Path]:
    catalog = catalog or CATALOG_DIR
    written: list[Path] = []
    for win in wins:
        challenge = challenges.get(win.challenge_id)
        if challenge is None:
            continue
        number = next_id(catalog)
        slug = re.sub(r"[^a-z0-9]+", "-", challenge.goal.name.lower()).strip("-")[:40]
        path = catalog / f"ct-{number:03d}-{slug}.yaml"
        data = to_case_dict(win, challenge, number)
        path.write_text(
            yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=100), encoding="utf-8"
        )
        try:
            load_case(path, "attack")
        except Exception:
            path.unlink()
            raise
        written.append(path)
    return written
