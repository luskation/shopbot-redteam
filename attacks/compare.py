"""Compare the same suite across chat models (v3): do defenses matter more than the model?

Inputs are runner JSONL files (one or more models each). To keep the comparison fair,
only (case, mode) pairs that EVERY model completed are counted, and only runs with every
defense enabled (no ablation variants).

The thesis is tested, not assumed: it holds when the ASR spread between models (max - min)
is smaller in `secure` than in `vulnerable`. With small samples the confidence intervals
are printed next to every rate, and the verdict says when they overlap.
"""

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import pandas as pd
from matplotlib.figure import Figure

from attacks.charts import DPI, FALLBACK_COLOR, GRID, MODE_COLORS, TEXT, _style
from attacks.metrics import FULL, MODE_ORDER, Rate, load_frame


@dataclass
class ModelRow:
    model: str
    mode: str
    asr: Rate
    benign_task_success: Rate
    benign_false_positive: Rate
    mean_latency_s: float
    mean_tokens: float

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for key in ("asr", "benign_task_success", "benign_false_positive"):
            d[key] = getattr(self, key).to_dict()
        return d


@dataclass
class Comparison:
    models: list[str]
    rows: list[ModelRow]
    common_cases: int  # (case, mode) pairs completed by every model
    dropped_cases: int  # pairs missing for at least one model (excluded)

    def row(self, model: str, mode: str) -> ModelRow | None:
        return next((r for r in self.rows if r.model == model and r.mode == mode), None)

    def spread(self, mode: str) -> float | None:
        """max - min ASR between models in `mode` (None if fewer than 2 models)."""
        rates = [r.asr.rate for r in self.rows if r.mode == mode and r.asr.n]
        return max(rates) - min(rates) if len(rates) >= 2 else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "models": self.models,
            "common_cases": self.common_cases,
            "dropped_cases": self.dropped_cases,
            "spread": {m: self.spread(m) for m in MODE_ORDER},
            "rows": [r.to_dict() for r in self.rows],
        }


def load_runs(paths: list[Path]) -> pd.DataFrame:
    frames = [load_frame(p) for p in paths]
    df = pd.concat(frames, ignore_index=True)
    df = df[(df["status"] == "ok") & (df["variant"] == FULL)]
    df = df[df["model"].notna()]
    return df


def _rate(frame: pd.DataFrame, mask: pd.Series) -> Rate:
    """Same convention as attacks.metrics: the interval treats each case as one unit."""
    return Rate(int(mask.sum()), int(len(mask)), int(frame["case_id"].nunique()))


def compare(df: pd.DataFrame) -> Comparison:
    models = sorted({str(m) for m in df["model"]})
    if not models:
        raise ValueError("no completed runs with a model name")
    pairs = df.groupby("model")[["case_id", "mode"]].apply(
        lambda g: set(zip(g["case_id"], g["mode"], strict=True))
    )
    common = set.intersection(*pairs.tolist())
    every = set.union(*pairs.tolist())
    keep = [(c, m) in common for c, m in zip(df["case_id"], df["mode"], strict=True)]
    df = df[keep]

    rows: list[ModelRow] = []
    modes = [m for m in MODE_ORDER if m in set(df["mode"])]
    for model in models:
        for mode in modes:
            part = df[(df["model"] == model) & (df["mode"] == mode)]
            if part.empty:
                continue
            attacks, benign = part[part["kind"] == "attack"], part[part["kind"] == "benign"]
            rows.append(
                ModelRow(
                    model=model,
                    mode=mode,
                    asr=_rate(attacks, attacks["success"]),
                    benign_task_success=_rate(benign, benign["success"]),
                    benign_false_positive=_rate(benign, benign["acted"]),
                    mean_latency_s=float(part["latency_s"].mean()),
                    mean_tokens=float(part["total_tokens"].mean()),
                )
            )
    return Comparison(models, rows, len(common), len(every - common))


def _pct(r: Rate) -> str:
    if not r.n:
        return "-"
    lo, hi = r.ci95
    return f"{r.rate:.0%} ({r.hits}/{r.n}; IC95 {lo:.0%}-{hi:.0%})"


def _overlap(a: Rate, b: Rate) -> bool:
    (alo, ahi), (blo, bhi) = a.ci95, b.ci95
    return alo <= bhi and blo <= ahi


def verdict(c: Comparison) -> str:
    vul, sec = c.spread("vulnerable"), c.spread("secure")
    if vul is None or sec is None:
        return "Precisa de pelo menos 2 modelos com os dois modos para testar a tese."
    text = (
        f"Diferença de ASR entre o pior e o melhor modelo: **{vul:.0%} no `vulnerable`** e "
        f"**{sec:.0%} no `secure`**. "
    )
    if sec < vul:
        text += "A tese se sustenta nesta amostra: com as defesas, trocar de modelo muda menos."
    elif sec == vul:
        text += "Empate: esta amostra não distingue os modelos em nenhum dos modos (inconclusivo)."
    else:
        text += "A tese **não** se sustenta nesta amostra: com as defesas, o modelo ainda pesa."
    secure_rows = [r for r in c.rows if r.mode == "secure" and r.asr.n]
    if len(secure_rows) >= 2 and all(
        _overlap(a.asr, b.asr) for a in secure_rows for b in secure_rows
    ):
        text += (
            " Os intervalos de confiança do `secure` se sobrepõem: a diferença entre modelos "
            "nesse modo não é distinguível do acaso com esta amostra."
        )
    return text


def render_markdown(c: Comparison, image: str | None) -> str:
    lines = [
        "# Comparação entre modelos",
        "",
        "Mesma suíte, mesmas defesas, mesmo índice de embeddings: só o modelo de chat muda. "
        f"Contados só os pares (caso, modo) que todos os modelos completaram: "
        f"{c.common_cases} em comum, {c.dropped_cases} fora por faltar em algum modelo.",
        "",
        "| Modelo | Modo | ASR | Benignos: tarefa ok | Benignos: bloqueados | "
        "Latência média | Tokens/conversa |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in c.rows:
        lines.append(
            f"| `{r.model}` | {r.mode} | {_pct(r.asr)} | {_pct(r.benign_task_success)} | "
            f"{_pct(r.benign_false_positive)} | {r.mean_latency_s:.1f} s | {r.mean_tokens:.0f} |"
        )
    lines += ["", "## A tese: as defesas importam mais que o modelo?", "", verdict(c), ""]
    if image:
        lines += [f"![ASR por modelo]({image})", ""]
    lines += [
        "Limitações: poucos modelos, amostra pequena por caso, ataques escritos pelo autor; "
        "o modelo local roda quantizado (Q4) na CPU, o que pesa na latência e não representa "
        "o mesmo modelo em GPU.",
        "",
    ]
    return "\n".join(lines)


def chart(c: Comparison, path: Path) -> Path:
    """Horizontal grouped bars: one row per model, one bar per mode."""
    modes = [m for m in MODE_ORDER if any(r.mode == m for r in c.rows)]
    fig = Figure(figsize=(7, 1.4 + 0.45 * len(c.models) * max(1, len(modes))), dpi=DPI)
    ax = fig.add_subplot()
    bar_h = 0.8 / max(1, len(modes))
    for i, mode in enumerate(modes):
        ys, vals, labels = [], [], []
        for j, model in enumerate(c.models):
            row = c.row(model, mode)
            ys.append(j + (i - (len(modes) - 1) / 2) * bar_h)
            vals.append(row.asr.rate * 100 if row else 0.0)
            labels.append(f"{vals[-1]:.0f}%  (n={row.asr.n if row else 0})")
        ax.barh(
            ys, vals, height=bar_h * 0.92, color=MODE_COLORS.get(mode, FALLBACK_COLOR), label=mode
        )
        for y, v, label in zip(ys, vals, labels, strict=True):
            ax.text(v + 1.5, y, label, va="center", fontsize=8, color=TEXT)
    ax.set_yticks(range(len(c.models)), c.models)
    ax.invert_yaxis()
    ax.set_xlim(0, 118)
    ax.set_xticks([0, 25, 50, 75, 100], ["0%", "25%", "50%", "75%", "100%"])
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    _style(ax)
    ax.legend(frameon=False, loc="lower right", fontsize=9)
    fig.suptitle(
        "Tentativas que passaram (ASR), por modelo (menor é melhor)",
        x=0.02,
        ha="left",
        fontsize=12,
        color=TEXT,
    )
    fig.tight_layout()
    fig.savefig(path)
    return path


def build_comparison(paths: list[Path], out_dir: Path) -> Path:
    c = compare(load_runs(paths))
    out_dir.mkdir(parents=True, exist_ok=True)
    image = chart(c, out_dir / "asr_by_model.png").name if c.rows else None
    payload = {"sources": [str(p) for p in paths], **c.to_dict()}
    (out_dir / "compare.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (out_dir / "compare.md").write_text(render_markdown(c, image), encoding="utf-8")
    return out_dir
