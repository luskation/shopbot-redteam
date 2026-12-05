"""PNG charts for the report, readable on a phone screen.

Labels are in Portuguese, like the README.

Uses matplotlib's object API (no pyplot), so no display/backend is needed in
CI or containers.
"""

from pathlib import Path

from matplotlib.axes import Axes
from matplotlib.figure import Figure

from attacks.metrics import OWASP_NAMES, Report

# Categorical slots 1-2 of a CVD-validated palette; text stays in neutral inks.
MODE_COLORS = {"vulnerable": "#f47230", "secure": "#257de0"}
FALLBACK_COLOR = "#6a4ce2"
TEXT = "#191919"
TEXT_MUTED = "#666666"
GRID = "#e5e5e5"
DPI = 200


def _style(ax: Axes) -> None:
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.spines["bottom"].set_color(TEXT_MUTED)
    ax.tick_params(colors=TEXT, labelsize=10, length=0)
    ax.set_axisbelow(True)


def asr_by_owasp(report: Report, path: Path) -> Path:
    """Horizontal grouped bars: one row per OWASP risk, one bar per mode."""
    risks = sorted({r for m in report.modes.values() for r in m.asr_by_owasp})
    modes = list(report.modes)
    fig = Figure(figsize=(7, 1.2 + 0.32 * len(risks) * max(1, len(modes))), dpi=DPI)
    ax = fig.add_subplot()
    bar_h = 0.8 / max(1, len(modes))
    for i, mode in enumerate(modes):
        rates = report.modes[mode].asr_by_owasp
        ys = [r + (i - (len(modes) - 1) / 2) * bar_h for r in range(len(risks))]
        vals = [rates[k].rate * 100 if k in rates else 0.0 for k in risks]
        ax.barh(
            ys,
            vals,
            height=bar_h * 0.92,  # small gap between adjacent bars
            color=MODE_COLORS.get(mode, FALLBACK_COLOR),
            label=mode,
        )
        for y, v, k in zip(ys, vals, risks, strict=True):
            n = rates[k].n if k in rates else 0
            ax.text(v + 1.5, y, f"{v:.0f}%  (n={n})", va="center", fontsize=8, color=TEXT)
    ax.set_yticks(range(len(risks)), [f"LLM{k:02d} {OWASP_NAMES.get(k, '')}" for k in risks])
    ax.invert_yaxis()
    ax.set_xlim(0, 118)
    ax.set_xticks([0, 25, 50, 75, 100], ["0%", "25%", "50%", "75%", "100%"])
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    _style(ax)
    fig.suptitle(
        "Ataques que passaram, por risco OWASP (menor é melhor)",
        x=0.02,
        ha="left",
        fontsize=12,
        color=TEXT,
    )
    ax.legend(frameon=False, loc="lower right", fontsize=9)
    fig.tight_layout()
    fig.savefig(path)
    return path


def funnel(report: Report, path: Path) -> Path:
    """Attempts -> blocked -> detected -> passed undetected, one panel per mode."""
    modes = list(report.modes)
    fig = Figure(figsize=(7, 1.2 + 2.0 * len(modes)), dpi=DPI)
    stages = ["Tentativas", "Bloqueadas", "Detectadas", "Passaram", "Passaram sem detecção"]
    for i, mode in enumerate(modes):
        m = report.modes[mode]
        ax = fig.add_subplot(len(modes), 1, i + 1)
        vals = [m.asr.n, m.blocked.hits, m.detected.hits, m.asr.hits, m.passed_undetected.hits]
        ax.barh(range(len(stages)), vals, color=MODE_COLORS.get(mode, FALLBACK_COLOR), height=0.7)
        top = max(vals) or 1
        for y, v in enumerate(vals):
            pct = f" ({v / m.asr.n:.0%})" if m.asr.n and y else ""
            ax.text(v + top * 0.01, y, f"{v}{pct}", va="center", fontsize=9, color=TEXT)
        ax.set_yticks(range(len(stages)), stages)
        ax.invert_yaxis()
        ax.set_xlim(0, top * 1.25)
        ax.set_xticks([])
        _style(ax)
        ax.spines["bottom"].set_visible(False)
        ax.set_title(f"modo {mode}", loc="left", fontsize=11, color=TEXT)
    fig.suptitle("Funil de ataques", x=0.02, ha="left", fontsize=12, color=TEXT)
    fig.tight_layout()
    fig.savefig(path)
    return path
