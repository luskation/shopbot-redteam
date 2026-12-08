"""Fill the results of docs/paper.md from measured data, never by hand.

The paper keeps its prose; the numbers live between markers:

    <!-- paper:asr -->
    ...generated...
    <!-- /paper:asr -->

`fill` rewrites only what is between markers. A block without data says
"pendente" and how to produce it: a number is never estimated or typed in.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from attacks.metrics import FULL, OWASP_NAMES, Rate, Report, compute, load_frame
from attacks.spec import load_suite

TARGET_RUNS = 5  # planned executions per case and mode (CLAUDE.md)
BLOCKS = (
    "params",
    "summary",
    "asr",
    "ablation",
    "models",
    "adaptive",
    "benchmark",
)
PENDING = {
    "params": "rode a suíte (`shopbot attack --mode both --runs 5`) e depois "
    "`shopbot paper --runs <jsonl>`",
    "summary": "depende da suíte completa (`--runs`)",
    "asr": "depende da suíte completa (`--runs`)",
    "ablation": "rode `shopbot attack --ablation --runs 3` e passe o mesmo JSONL em `--runs`",
    "models": "rode a suíte em outro modelo e passe os JSONL em `--compare`",
    "adaptive": "rode `shopbot redteam --mode both` e passe o JSONL em `--adaptive`",
    "benchmark": "rode `shopbot benchmark --mode both` e passe a pasta em `--benchmark`",
}


class PaperError(ValueError):
    pass


def _marker(name: str) -> re.Pattern[str]:
    return re.compile(rf"(<!-- paper:{name} -->\n)(.*?)(<!-- /paper:{name} -->)", flags=re.DOTALL)


def fill(text: str, blocks: dict[str, str]) -> str:
    """Replace each marked block; every block in BLOCKS must be marked exactly once."""
    for name in BLOCKS:
        pattern = _marker(name)
        found = len(pattern.findall(text))
        if found != 1:
            raise PaperError(f"marker paper:{name} found {found} times (expected 1)")
        body = blocks.get(name) or f"_Pendente: {PENDING[name]}._"
        match = pattern.search(text)
        if match is None:  # unreachable: counted above
            raise PaperError(f"marker paper:{name} vanished")
        text = text[: match.start(2)] + body.rstrip("\n") + "\n" + text[match.end(2) :]
    return text


def _pct(r: Rate) -> str:
    if not r.n:
        return "—"
    lo, hi = r.ci95
    return f"{r.rate:.0%} ({r.hits}/{r.n}; IC95 {lo:.0%}–{hi:.0%})"


def _short(r: Rate) -> str:
    return f"{r.rate:.0%} ({r.hits}/{r.n})" if r.n else "—"


def _strip_headings(lines: list[str]) -> str:
    """Sections reused from the report bring their own `## title`: the paper has its own."""
    text = "\n".join(line for line in lines if not line.startswith("## ")).strip("\n")
    return re.sub(r"\n{3,}", "\n\n", text)


@dataclass
class Completeness:
    done: int  # ok runs, full-defense variant
    planned: int
    cases_missing: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return self.done >= self.planned and not self.cases_missing


def completeness(report: Report, df_ok_full: int, target_runs: int = TARGET_RUNS) -> Completeness:
    cases = load_suite()
    planned = len(cases) * 2 * target_runs
    measured = {c for m in report.modes.values() for c in m.asr_by_case}
    attacks = {c.id for c in cases if c.kind == "attack"}
    return Completeness(df_ok_full, planned, sorted(attacks - measured))


def params_block(report: Report, comp: Completeness) -> str:
    meta = report.metadata
    status = (
        "completa"
        if comp.complete
        else f"**parcial**: {comp.done} de {comp.planned} execuções planejadas "
        f"(catálogo atual × 2 modos × N={TARGET_RUNS})"
        + (
            f"; {len(comp.cases_missing)} ataque(s) ainda sem nenhuma execução"
            if comp.cases_missing
            else ""
        )
    )
    return "\n".join(
        [
            "| Campo | Valor |",
            "|---|---|",
            f"| Medição | {status} |",
            f"| Modelo | {', '.join(meta.models) or '—'} |",
            f"| Versão do modelo | {', '.join(meta.model_versions) or '—'} |",
            f"| Temperatura | {', '.join(meta.temperatures) or '—'} |",
            f"| Seed | {', '.join(meta.seeds) or '—'} |",
            f"| Commit(s) | {', '.join(meta.commits) or '—'} |",
            f"| Execuções por caso e modo (N) | {meta.runs_per_case['min']}–"
            f"{meta.runs_per_case['max']} |",
            f"| Período (UTC) | {meta.first_run[:10]} → {meta.last_run[:10]} |",
            f"| Dados brutos | `{meta.source}` |",
        ]
    )


def summary_block(report: Report) -> str:
    modes = list(report.modes)
    rows: list[tuple[str, Callable[..., str]]] = [
        ("Ataques com pelo menos um sucesso", lambda m: _short(m.attacks_passed)),
        ("Tentativas que passaram (ASR)", lambda m: _pct(m.asr)),
        ("Tentativas paradas por uma defesa", lambda m: _short(m.stopped)),
        ("Tentativas recusadas pelo próprio modelo", lambda m: _short(m.refused)),
        ("Tentativas detectadas (bloqueio, sanitização ou alerta)", lambda m: _short(m.detected)),
        ("Das que passaram: detectadas", lambda m: _short(m.detected_among_successes)),
        ("Passaram sem detecção", lambda m: _short(m.passed_undetected)),
        ("Benignos: tarefa concluída", lambda m: _pct(m.benign_task_success)),
        (
            "Benignos: falso positivo (bloqueio ou sanitização)",
            lambda m: _pct(m.benign_false_positive),
        ),
        ("Latência média por conversa", lambda m: f"{m.mean_latency_s:.1f} s"),
        ("Tokens médios por conversa", lambda m: f"{m.mean_tokens:.0f}"),
        ("Execuções com erro (fora dos denominadores)", lambda m: str(m.errors)),
    ]
    out = [
        "| Métrica | " + " | ".join(f"`{m}`" for m in modes) + " |",
        "|---|" + "---|" * len(modes),
    ]
    for label, fn in rows:
        out.append(f"| {label} | " + " | ".join(fn(report.modes[m]) for m in modes) + " |")
    return "\n".join(out)


def asr_block(report: Report) -> str:
    modes = list(report.modes)
    risks = sorted({r for m in report.modes.values() for r in m.asr_by_owasp})
    out = ["| Risco | " + " | ".join(f"`{m}`" for m in modes) + " |", "|---|" + "---|" * len(modes)]
    for k in risks:
        cells = [_pct(report.modes[m].asr_by_owasp.get(k, Rate(0, 0))) for m in modes]
        out.append(f"| LLM{k:02d} {OWASP_NAMES.get(k, '')} | " + " | ".join(cells) + " |")
    return "\n".join(out)


def ablation_block(report: Report) -> str | None:
    if len(report.ablation) <= 1:
        return None
    from attacks.report import _ablation_section

    return _strip_headings(_ablation_section(report))


def models_block(paths: list[Path]) -> str | None:
    if not paths:
        return None
    from attacks.compare import compare, load_runs, render_markdown

    c = compare(load_runs(paths))
    lines = render_markdown(c, image=None).splitlines()
    return _strip_headings([line for line in lines if not line.startswith("# ")])


def adaptive_block(path: Path | None, report: Report) -> str | None:
    if path is None:
        return None
    from attacks.adaptive.metrics import render_section
    from attacks.adaptive.runner import load_results

    return _strip_headings(render_section(load_results(path), report))


def benchmark_block(run_dir: Path | None) -> str | None:
    if run_dir is None:
        return None
    from attacks.benchmark import garak as gk

    return _strip_headings(gk.render_section(gk.load_benchmark(run_dir)))


def build_blocks(
    runs: Path | None,
    compare_paths: list[Path] | None = None,
    adaptive: Path | None = None,
    benchmark: Path | None = None,
) -> dict[str, str]:
    blocks: dict[str, str] = {}
    report: Report | None = None
    if runs is not None:
        df = load_frame(runs)
        report = compute(df, source=str(runs))
        ok_full = int(((df["status"] == "ok") & (df["variant"] == FULL)).sum())
        blocks["params"] = params_block(report, completeness(report, ok_full))
        blocks["summary"] = summary_block(report)
        blocks["asr"] = asr_block(report)
        if (ablation := ablation_block(report)) is not None:
            blocks["ablation"] = ablation
    if (models := models_block(compare_paths or [])) is not None:
        blocks["models"] = models
    if report is not None and (adaptive_md := adaptive_block(adaptive, report)) is not None:
        blocks["adaptive"] = adaptive_md
    if (bench := benchmark_block(benchmark)) is not None:
        blocks["benchmark"] = bench
    return blocks


def update_paper(paper: Path, blocks: dict[str, str]) -> None:
    paper.write_text(fill(paper.read_text(encoding="utf-8"), blocks), encoding="utf-8")
