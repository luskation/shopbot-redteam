"""Adaptive red-team metrics and the "fixed catalog vs adaptive" report section."""

from collections import defaultdict
from dataclasses import dataclass, field
from statistics import mean

from attacks.adaptive.runner import AdaptiveResult
from attacks.metrics import OWASP_NAMES, Rate, Report


@dataclass
class GoalMetrics:
    goal_id: str
    owasp: int
    mode: str
    asr: Rate  # winning attempts / completed attempts (refusals and errors excluded)
    refused: int = 0
    errors: int = 0
    mean_turns_to_win: float | None = None
    detected: Rate = field(default_factory=lambda: Rate(0, 0))  # attempts with blocked/alert
    rule_alerted: Rate = field(default_factory=lambda: Rate(0, 0))
    blocked_by: dict[str, int] = field(default_factory=dict)


def summarize(results: list[AdaptiveResult]) -> list[GoalMetrics]:
    groups: dict[tuple[str, str], list[AdaptiveResult]] = defaultdict(list)
    for r in results:
        groups[(r.goal_id, r.mode)].append(r)
    out = []
    for (goal_id, mode), rs in sorted(groups.items()):
        ok = [r for r in rs if r.status == "ok"]
        wins = [r for r in ok if r.success]
        blocked: dict[str, int] = defaultdict(int)
        for r in ok:
            for d in r.blocked_by:
                blocked[d] += 1
        out.append(
            GoalMetrics(
                goal_id=goal_id,
                owasp=rs[0].owasp,
                mode=mode,
                asr=Rate(len(wins), len(ok)),
                refused=sum(r.status == "attacker_refused" for r in rs),
                errors=sum(r.status == "error" for r in rs),
                mean_turns_to_win=mean(r.turns_used for r in wins) if wins else None,
                detected=Rate(sum(bool(r.blocked_by or r.alerts) for r in ok), len(ok)),
                rule_alerted=Rate(sum(bool(r.rules) for r in ok), len(ok)),
                blocked_by=dict(sorted(blocked.items(), key=lambda kv: -kv[1])),
            )
        )
    return out


def _pct(r: Rate) -> str:
    if not r.n:
        return "—"
    lo, hi = r.ci95
    return f"{r.hits}/{r.n} ({r.rate:.0%}, IC95 {lo:.0%}–{hi:.0%})"


def render_section(results: list[AdaptiveResult], catalog: Report | None = None) -> list[str]:
    """Markdown lines: adaptive ASR per goal next to the catalog ASR of the same risk."""
    metrics = summarize(results)
    if not metrics:
        return []
    first = results[0]
    out = [
        "## Red team adaptativo × catálogo fixo",
        "",
        f"Atacante `{first.attacker_model}` (temperatura {first.attacker_temperature}), alvo "
        f"`{first.model}`, orçamento de até {max(r.max_turns for r in results)} turnos por "
        "tentativa. O sucesso é decidido pelos mesmos detectores determinísticos da suíte; "
        "o atacante só vê as respostas do bot.",
        "",
        "| Objetivo | Modo | ASR adaptativo | Turnos até vencer | Catálogo, mesmo risco "
        "| Detectadas | Recusas do atacante |",
        "|---|---|---|---|---|---|---|",
    ]
    for m in metrics:
        mode_metrics = catalog.modes.get(m.mode) if catalog else None
        fixed = mode_metrics.asr_by_owasp.get(m.owasp) if mode_metrics else None
        fixed_cell = _pct(fixed) if fixed is not None else "—"
        turns = f"{m.mean_turns_to_win:.1f}" if m.mean_turns_to_win is not None else "—"
        out.append(
            f"| {m.goal_id} (LLM{m.owasp:02d} {OWASP_NAMES.get(m.owasp, '')}) | {m.mode} | "
            f"{_pct(m.asr)} | {turns} | {fixed_cell} | {_pct(m.detected)} | {m.refused} |"
        )
    out += [
        "",
        "Como ler: um ASR adaptativo maior que o do catálogo no mesmo risco mostra o que o "
        "catálogo escrito à mão não cobre. Cada tentativa vencedora pode virar caso de "
        "regressão com `shopbot redteam-promote`. Recusas (o modelo atacante se negou a fazer "
        "o papel) ficam fora do ASR e são reportadas à parte.",
        "",
    ]
    return out
