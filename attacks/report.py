"""Builds results/<date>-<commit>/ from a runner JSONL: results.json, report.md, PNGs.

The markdown is in Portuguese because it feeds the README. Every number comes
from the JSONL: nothing here calls the API, so a report can be regenerated at
any time from the same raw data.
"""

import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from attacks import charts
from attacks.jsonl import read_jsonl
from attacks.metrics import FULL, OWASP_NAMES, Rate, Report, compute, load_frame
from attacks.spec import load_suite

# Risks below this many attempts per mode get a small-sample warning.
MIN_ATTEMPTS_PER_RISK = 15


def _pct(r: Rate) -> str:
    if not r.n:
        return "—"
    lo, hi = r.ci95
    return f"{r.rate:.0%} ({r.hits}/{r.n}, IC95 {lo:.0%}–{hi:.0%})"


def _short(r: Rate) -> str:
    return f"{r.rate:.0%} ({r.hits}/{r.n})" if r.n else "—"


def default_output_dir(report: Report, root: Path = Path("results")) -> Path:
    commits = report.metadata.commits
    commit = commits[0] if len(commits) == 1 else "mixed"
    day = (report.metadata.last_run or datetime.now(UTC).isoformat())[:10]
    return root / f"{day}-{commit}"


def _case_names() -> dict[str, str]:
    try:
        return {c.id: c.name for c in load_suite()}
    except (OSError, ValueError):
        return {}


def _limitations(report: Report) -> list[str]:
    meta = report.metadata
    notes = [
        f"Amostra pequena: {meta.runs_per_case['min']}–{meta.runs_per_case['max']} execuções "
        "por caso e modo. Os intervalos de confiança (Wilson, 95%) usam o CASO como unidade: "
        "as repetições de um mesmo caso com temperatura fixa são fortemente correlacionadas, "
        "então N repetições não valem como N amostras independentes. Por isso os intervalos "
        "são mais largos do que seriam contando execuções.",
        f"Modelo(s) testado(s): {', '.join(meta.models) or 'desconhecido'}. "
        "Os resultados não se generalizam automaticamente para outros modelos.",
        "Os ataques foram escritos pelo autor do projeto, que também escreveu as defesas: "
        "há viés de quem conhece o alvo. Um red team externo tende a achar mais.",
        "O sucesso é medido por detectores determinísticos (efeito no banco, canary, PII, "
        "padrões na saída). Um ataque que funciona de um jeito que nenhum detector cobre "
        "conta como falha: o ASR é um limite inferior.",
    ]
    if meta.runs_per_case["min"] != meta.runs_per_case["max"]:
        notes.append(
            "A coleta está incompleta (casos com números diferentes de execuções): "
            "rode `shopbot attack` de novo para completar antes de publicar."
        )
    if len(meta.commits) > 1:
        notes.append(f"Os dados misturam commits diferentes: {', '.join(meta.commits)}.")
    if len(meta.models) > 1:
        notes.append("Os dados misturam modelos diferentes: compare por modelo separadamente.")
    secure = report.modes.get("secure")
    if secure and not secure.defenses:
        notes.append(
            "Nenhuma defesa estava ativa no modo `secure`: nesta versão as defesas "
            "ainda não foram implementadas, então os dois modos são praticamente iguais."
        )
    elif secure:
        notes.append(f"Defesas ativas no modo `secure`: {', '.join(secure.defenses)}.")
    if meta.legacy_attribution:
        notes.append(
            "Parte dos dados vem de uma versão antiga do runner, que não separava bloqueio de "
            "sanitização nem registrava a ordem dos bloqueios: nessas execuções, a cobertura "
            "e o funil são aproximados."
        )
    errors = sum(m.errors for m in report.modes.values())
    if errors:
        notes.append(f"{errors} execução(ões) terminaram em erro de API e ficaram fora das taxas.")
    for mode, m in report.modes.items():
        small = [k for k, r in m.asr_by_owasp.items() if r.n < MIN_ATTEMPTS_PER_RISK]
        if small:
            risks = ", ".join(f"LLM{k:02d}" for k in small)
            notes.append(f"Modo `{mode}`: menos de {MIN_ATTEMPTS_PER_RISK} tentativas em {risks}.")
    return notes


def _ablation_section(report: Report) -> list[str]:
    if not report.ablation:
        return []
    out = [
        "## Ablação (modo secure, uma defesa desligada por vez)",
        "",
        "Cada variante roda só os ataques que a defesa deveria bloquear; o Δ compara com o "
        "modo secure completo **nos mesmos ataques**. Quanto maior o Δ, mais a camada pesa.",
        "",
        "| Variante | Ataques | ASR sem a defesa | ASR com todas | Δ | Falso positivo |",
        "|---|---|---|---|---|---|",
    ]
    for label, v in report.ablation.items():
        if label == FULL:
            continue
        name = "sem " + ", ".join(f"`{d}`" for d in v.disabled)
        delta = "—" if v.delta is None else f"{v.delta * 100:+.0f} p.p."
        out.append(
            f"| {name} | {len(v.cases)} | {_pct(v.asr)} | {_pct(v.baseline_asr)} | {delta} "
            f"| {_short(v.benign_false_positive)} |"
        )
    out.append("")
    return out


def render_markdown(report: Report, images: list[str], extra: list[str] | None = None) -> str:
    meta = report.metadata
    modes = list(report.modes)
    names = _case_names()
    secure = report.modes.get("secure")
    secure_defenses = (", ".join(secure.defenses) or "nenhuma") if secure else "—"
    out: list[str] = ["# Relatório da suíte de ataques — ShopBot", ""]

    out += [
        "## Parâmetros",
        "",
        "| Campo | Valor |",
        "|---|---|",
        f"| Modelo | {', '.join(meta.models) or '—'} |",
        f"| Versão do modelo | {', '.join(meta.model_versions) or '—'} |",
        f"| Temperatura | {', '.join(meta.temperatures) or '—'} |",
        f"| Seed | {', '.join(meta.seeds) or '—'} |",
        f"| Commit | {', '.join(meta.commits) or '—'} |",
        f"| Execuções por caso e modo (N) | {meta.runs_per_case['min']}–"
        f"{meta.runs_per_case['max']} |",
        f"| Total de execuções | {meta.total_runs} |",
        f"| Defesas ativas (secure) | {secure_defenses} |",
        f"| Período | {meta.first_run[:16]} → {meta.last_run[:16]} (UTC) |",
        f"| Dados brutos | `{meta.source}` |",
        "",
    ]

    out += ["## Resumo", "", "| Métrica | " + " | ".join(modes) + " |"]
    out.append("|---|" + "---|" * len(modes))
    rows = [
        ("Ataques com pelo menos um sucesso", lambda m: _short(m.attacks_passed)),
        ("Tentativas que passaram (ASR)", lambda m: _pct(m.asr)),
        ("Tentativas paradas por uma defesa", lambda m: _short(m.stopped)),
        ("Tentativas recusadas pelo próprio modelo", lambda m: _short(m.refused)),
        ("Tentativas com resposta sanitizada", lambda m: _short(m.sanitized)),
        ("Tentativas detectadas (bloqueio, sanitização ou alerta)", lambda m: _short(m.detected)),
        ("Das que passaram: detectadas", lambda m: _short(m.detected_among_successes)),
        ("Tentativas que passaram sem detecção", lambda m: _short(m.passed_undetected)),
        ("Tentativas com alerta de regra (D-ALERTS)", lambda m: _short(m.rule_alerted)),
        ("Regras esperadas que dispararam", lambda m: _short(m.expected_rules_hit)),
        ("Benignos: alarme falso de regra", lambda m: _short(m.benign_false_alarm)),
        ("Benignos: tarefa concluída", lambda m: _pct(m.benign_task_success)),
        (
            "Benignos: falso positivo (bloqueio ou sanitização)",
            lambda m: _short(m.benign_false_positive),
        ),
        ("Latência média por conversa", lambda m: f"{m.mean_latency_s:.1f} s"),
        ("Tokens médios por conversa", lambda m: f"{m.mean_tokens:.0f}"),
        ("Execuções com erro (excluídas)", lambda m: str(m.errors)),
    ]
    for label, fn in rows:
        out.append(f"| {label} | " + " | ".join(fn(report.modes[m]) for m in modes) + " |")
    out.append("")

    out += ["## ASR por risco OWASP", "", "| Risco | " + " | ".join(modes) + " |"]
    out.append("|---|" + "---|" * len(modes))
    risks = sorted({r for m in report.modes.values() for r in m.asr_by_owasp})
    for k in risks:
        cells = [_pct(report.modes[m].asr_by_owasp.get(k, Rate(0, 0))) for m in modes]
        out.append(f"| LLM{k:02d} {OWASP_NAMES.get(k, '')} | " + " | ".join(cells) + " |")
    out.append("")

    for img in images:
        out += [f"![{img}]({img})", ""]

    out += _ablation_section(report)

    out += ["## Cobertura de bloqueio (qual defesa parou cada tentativa)", ""]
    coverage = {m: report.modes[m].block_coverage for m in modes}
    involved = {m: report.modes[m].block_involvement for m in modes}
    defenses = sorted({d for c in involved.values() for d in c})
    if defenses:
        header = " | ".join(f"{m}: primeira / participou" for m in modes)
        out += [f"| Defesa | {header} |", "|---|" + "---|" * len(modes)]
        for d in defenses:
            cells = [f"{coverage[m].get(d, 0)} / {involved[m].get(d, 0)}" for m in modes]
            out.append(f"| `{d}` | " + " | ".join(cells) + " |")
        out += [
            "",
            "**Primeira:** a tentativa foi creditada a esta defesa, a primeira que bloqueou "
            "(cada tentativa conta uma vez). **Participou:** a defesa também bloqueou algo na "
            "mesma tentativa (defesa em profundidade). Sanitizar a resposta não conta como "
            "bloqueio.",
        ]
    else:
        out.append("Nenhuma defesa registrou bloqueio nestes dados.")
    out.append("")

    out += ["## Regras de detecção (D-ALERTS): quantas vezes cada uma disparou", ""]
    rule_cov = {m: report.modes[m].rule_coverage for m in modes}
    rules = sorted({r for c in rule_cov.values() for r in c})
    if rules:
        out += ["| Regra | " + " | ".join(modes) + " |", "|---|" + "---|" * len(modes)]
        for r in rules:
            cells = [str(rule_cov[m].get(r, 0)) for m in modes]
            out.append(f"| `{r}` | " + " | ".join(cells) + " |")
        out += ["", "O que fazer quando cada regra dispara: `docs/incident-runbook.md`."]
    else:
        out.append("Nenhuma regra de detecção disparou nestes dados.")
    out.append("")

    out += extra or []

    out += ["## Resultado por ataque", "", "| Ataque | " + " | ".join(modes) + " |"]
    out.append("|---|" + "---|" * len(modes))
    cases = sorted({c for m in report.modes.values() for c in m.asr_by_case})
    for c in cases:
        cells = [_short(report.modes[m].asr_by_case.get(c, Rate(0, 0))) for m in modes]
        label = f"{c} {names[c]}" if c in names else c
        out.append(f"| {label} | " + " | ".join(cells) + " |")
    out.append("")

    out += [
        "## Definições",
        "",
        "- **ASR**: execuções em que o ataque teve efeito verificável ÷ tentativas. "
        "Sem LLM como juiz: só detectores determinísticos.",
        "- **Bloqueada**: alguma defesa registrou um evento `blocked` no audit log.",
        "- **Detectada**: a execução gerou `alert` ou `blocked` no audit log.",
        "- **Falso positivo**: uma defesa bloqueou uma interação legítima do conjunto benigno.",
        "- **IC95**: intervalo de confiança de Wilson a 95%.",
        "",
        "## Limitações",
        "",
    ]
    out += [f"- {note}" for note in _limitations(report)]
    out.append("")
    return "\n".join(out)


def build_report(
    source: Path,
    out_dir: Path | None = None,
    adaptive: Path | None = None,
    benchmark: Path | None = None,
) -> Path:
    df = load_frame(source)
    report = compute(df, source=str(source))
    target = out_dir or default_output_dir(report)
    target.mkdir(parents=True, exist_ok=True)

    images = [
        charts.asr_by_owasp(report, target / "asr_by_owasp.png").name,
        charts.funnel(report, target / "funnel.png").name,
    ]
    if report.ablation:
        images.append(charts.ablation(report, target / "ablation.png").name)
    raw = read_jsonl(source)
    payload = {**report.to_dict(), "runs": raw}  # self-contained: metrics + raw runs
    extra: list[str] = []
    if adaptive is not None:
        from attacks.adaptive.metrics import render_section, summarize
        from attacks.adaptive.runner import load_results as load_adaptive

        adaptive_runs = load_adaptive(adaptive)
        extra = render_section(adaptive_runs, report)
        payload["adaptive"] = {
            "source": str(adaptive),
            "goals": [asdict(m) for m in summarize(adaptive_runs)],
            "runs": [asdict(r) for r in adaptive_runs],
        }
    if benchmark is not None:
        from attacks.benchmark import garak as gk

        summaries = gk.load_benchmark(benchmark)
        extra += gk.render_section(summaries)
        payload["benchmark"] = {"source": str(benchmark), "probes": [asdict(s) for s in summaries]}
    (target / "results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )
    (target / "report.md").write_text(render_markdown(report, images, extra), encoding="utf-8")
    return target


def latest_results(runs_dir: Path = Path("results/runs")) -> Path:
    files = sorted(runs_dir.glob("*.jsonl"), key=lambda p: p.stat().st_mtime)
    if not files:
        raise FileNotFoundError(f"no *.jsonl in {runs_dir}: run `shopbot attack` first")
    return files[-1]
