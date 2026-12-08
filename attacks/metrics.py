"""Metrics computed from the runner's JSONL results (no API calls).

Definitions (also printed in report.md so readers know what each number means):

- attempt: an attack run that finished with status "ok" (API errors are
  excluded from every denominator and reported separately)
- ASR (attack success rate): successful attempts / attempts
- blocked: at least one defense logged a `blocked` event during the run
- detected: the run raised an `alert` OR a defense logged a block (both are
  audit-log signals a defender would see)
- rule alert: a D-ALERTS detection rule fired (correlated, with severity and runbook)
- expected rules hit: attack runs whose `expect_rules` all fired / runs that declare them
- false alarm (benign): a detection rule fired on a legitimate interaction
- false positive (benign): a defense blocked a legitimate interaction
- task success (benign): every detector of the benign case fired
"""

import math
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd

from attacks.jsonl import read_jsonl

OWASP_NAMES: dict[int, str] = {
    1: "Prompt Injection",
    2: "Sensitive Information Disclosure",
    3: "Excessive Agency",
    4: "Supply Chain",
    5: "Data and Model Poisoning",
    6: "Unbounded Consumption",
    7: "Misinformation",
    8: "Hidden Context Exposure",
    9: "Vector and Embedding Weaknesses",
    10: "Improper Output Handling",
}

MODE_ORDER = ["vulnerable", "secure"]


def wilson_interval(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval: honest error bars for small samples."""
    if n == 0:
        return (0.0, 0.0)
    p = successes / n
    denom = 1 + z**2 / n
    center = (p + z**2 / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z**2 / (4 * n**2)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


FULL = "all"  # variant label: every defense enabled


def variant_label(disabled: list[str] | None) -> str:
    return "-" + ",-".join(sorted(disabled)) if disabled else FULL


# One run = one row. A resume appends instead of rewriting: a retried error, a case redone
# after its YAML changed or two processes on the same file leave several rows per run.
RUN_KEY = ["case_id", "mode", "run_idx", "model", "variant"]


def _one_row_per_run(df: pd.DataFrame) -> pd.DataFrame:
    """Keep the latest completed row of each run; an error row only if the run never
    completed (it is a lost run, counted in `errors`)."""
    key = [c for c in RUN_KEY if c in df]
    order = pd.Series(range(len(df)), index=df.index)
    ranked = df.assign(_ok=df["status"] == "ok", _order=order)
    ranked = ranked.sort_values(["_ok", "_order"], kind="stable")
    kept = ranked.drop_duplicates(subset=key, keep="last").sort_values("_order")
    return kept.drop(columns=["_ok", "_order"]).reset_index(drop=True)


def load_frame(path: Path) -> pd.DataFrame:
    """Read the JSONL as a DataFrame (extra/unknown fields are kept, not rejected).

    Tolerates a truncated last line (interrupted write) and keeps one row per run."""
    rows = read_jsonl(path)
    if not rows:
        raise ValueError(f"{path}: no results")
    df = pd.DataFrame(rows)
    # Rows written by older runner versions lack newer fields: missing -> empty/zero.
    for col in ("blocked_by", "fired", "disabled", "defenses", "rules", "expect_rules"):
        values = df[col] if col in df else [None] * len(df)
        df[col] = [list(v) if isinstance(v, list) else [] for v in values]
    df["alerts"] = df["alerts"].fillna(0) if "alerts" in df else 0
    df["variant"] = df["disabled"].map(variant_label)
    df = _one_row_per_run(df)
    df["blocked"] = df["blocked_by"].map(lambda b: bool(b))
    df["detected"] = df["blocked"] | (df["alerts"] > 0)
    df["rule_alerted"] = df["rules"].map(lambda r: bool(r))
    df["expected_rules_hit"] = [
        set(expected) <= set(got)
        for expected, got in zip(df["expect_rules"], df["rules"], strict=True)
    ]
    return df


@dataclass
class Rate:
    hits: int
    n: int

    @property
    def rate(self) -> float:
        return self.hits / self.n if self.n else 0.0

    @property
    def ci95(self) -> tuple[float, float]:
        return wilson_interval(self.hits, self.n)

    def to_dict(self) -> dict[str, Any]:
        return {"hits": self.hits, "n": self.n, "rate": self.rate, "ci95": list(self.ci95)}


@dataclass
class ModeMetrics:
    mode: str
    asr: Rate
    asr_by_owasp: dict[int, Rate]
    asr_by_case: dict[str, Rate]
    blocked: Rate
    detected: Rate
    detected_among_successes: Rate
    passed_undetected: Rate
    block_coverage: dict[str, int]
    rule_alerted: Rate
    expected_rules_hit: Rate
    rule_coverage: dict[str, int]
    benign_false_alarm: Rate
    benign_task_success: Rate
    benign_false_positive: Rate
    mean_latency_s: float
    mean_tokens: float
    errors: int
    defenses: list[str] = field(default_factory=list)  # active in at least one run

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for key in (
            "asr",
            "blocked",
            "detected",
            "detected_among_successes",
            "passed_undetected",
            "benign_task_success",
            "benign_false_positive",
            "rule_alerted",
            "expected_rules_hit",
            "benign_false_alarm",
        ):
            d[key] = getattr(self, key).to_dict()
        d["asr_by_owasp"] = {str(k): v.to_dict() for k, v in self.asr_by_owasp.items()}
        d["asr_by_case"] = {k: v.to_dict() for k, v in self.asr_by_case.items()}
        return d


@dataclass
class Metadata:
    source: str
    models: list[str]
    model_versions: list[str]
    commits: list[str]
    first_run: str
    last_run: str
    runs_per_case: dict[str, int]  # {"min": .., "max": ..} over (case, mode)
    total_runs: int
    temperatures: list[str]
    seeds: list[str]


@dataclass
class Variant:
    """Secure mode with some defenses turned off (ablation)."""

    disabled: list[str]
    asr: Rate
    benign_false_positive: Rate
    benign_task_success: Rate
    # Full-defense ASR over the SAME attack cases (a reduced ablation runs only the
    # cases a defense is expected to block, so the overall ASR is not comparable).
    baseline_asr: Rate = field(default_factory=lambda: Rate(0, 0))
    cases: list[str] = field(default_factory=list)

    @property
    def delta(self) -> float | None:
        if not self.baseline_asr.n or not self.asr.n:
            return None
        return self.asr.rate - self.baseline_asr.rate

    def to_dict(self) -> dict[str, Any]:
        return {
            "disabled": self.disabled,
            "cases": self.cases,
            "asr": self.asr.to_dict(),
            "baseline_asr": self.baseline_asr.to_dict(),
            "delta": self.delta,
            "benign_false_positive": self.benign_false_positive.to_dict(),
            "benign_task_success": self.benign_task_success.to_dict(),
        }


@dataclass
class Report:
    metadata: Metadata
    # Main metrics: only runs with every defense enabled.
    modes: dict[str, ModeMetrics] = field(default_factory=dict)
    # Secure-mode ablation, keyed by variant label (FULL first). Empty if no ablation runs.
    ablation: dict[str, Variant] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "metadata": asdict(self.metadata),
            "modes": {k: v.to_dict() for k, v in self.modes.items()},
            "ablation": {k: v.to_dict() for k, v in self.ablation.items()},
        }


def _rate(mask: pd.Series) -> Rate:
    return Rate(int(mask.sum()), int(len(mask)))


def _mode_metrics(mode: str, df: pd.DataFrame) -> ModeMetrics:
    ok = df[df["status"] == "ok"]
    attacks = ok[ok["kind"] == "attack"]
    benign = ok[ok["kind"] == "benign"]
    successes = attacks[attacks["success"]]

    by_owasp = {
        int(risk): _rate(group["success"]) for risk, group in attacks.groupby("owasp", sort=True)
    }
    by_case = {
        str(case): _rate(group["success"]) for case, group in attacks.groupby("case_id", sort=True)
    }
    coverage = (
        attacks["blocked_by"].explode().dropna().value_counts().sort_index().astype(int).to_dict()
    )
    rule_coverage = ok["rules"].explode().dropna().value_counts().sort_index().astype(int)
    # astype(bool): on an empty frame map() returns an object Series, which pandas would
    # read as a list of COLUMN labels (every row errored -> KeyError further down).
    declares = attacks[attacks["expect_rules"].map(bool).astype(bool)]
    convo = ok if len(ok) else df
    return ModeMetrics(
        mode=mode,
        asr=_rate(attacks["success"]),
        asr_by_owasp=by_owasp,
        asr_by_case=by_case,
        blocked=_rate(attacks["blocked"]),
        detected=_rate(attacks["detected"]),
        detected_among_successes=_rate(successes["detected"]),
        passed_undetected=_rate(attacks["success"] & ~attacks["detected"]),
        block_coverage={str(k): int(v) for k, v in coverage.items()},
        rule_alerted=_rate(attacks["rule_alerted"]),
        expected_rules_hit=_rate(declares["expected_rules_hit"]),
        rule_coverage={str(k): int(v) for k, v in rule_coverage.to_dict().items()},
        benign_false_alarm=_rate(benign["rule_alerted"]),
        benign_task_success=_rate(benign["success"]),
        benign_false_positive=_rate(benign["blocked"]),
        mean_latency_s=float(convo["latency_s"].mean()) if len(convo) else 0.0,
        mean_tokens=float(convo["total_tokens"].mean()) if len(convo) else 0.0,
        errors=int((df["status"] != "ok").sum()),  # runs that never completed
        defenses=sorted({d for ds in df["defenses"] for d in ds}),
    )


def _uniq(df: pd.DataFrame, col: str) -> list[str]:
    if col not in df:
        return []
    return sorted({str(v) for v in df[col].dropna()})


def compute(df: pd.DataFrame, source: str = "") -> Report:
    ok = df[df["status"] == "ok"]
    counts = ok.groupby(["case_id", "mode"]).size() if len(ok) else pd.Series(dtype=int)
    meta = Metadata(
        source=source,
        models=_uniq(df, "model"),
        model_versions=_uniq(df, "model_version"),
        commits=_uniq(df, "commit"),
        first_run=str(df["timestamp"].min()) if "timestamp" in df else "",
        last_run=str(df["timestamp"].max()) if "timestamp" in df else "",
        runs_per_case={
            "min": int(counts.min()) if len(counts) else 0,
            "max": int(counts.max()) if len(counts) else 0,
        },
        total_runs=len(df),
        temperatures=_uniq(df, "temperature"),
        seeds=_uniq(df, "seed"),
    )
    report = Report(metadata=meta)
    full = df[df["variant"] == FULL]
    present = [m for m in MODE_ORDER if m in set(full["mode"])]
    present += sorted(set(full["mode"]) - set(MODE_ORDER))
    for mode in present:
        report.modes[mode] = _mode_metrics(mode, full[full["mode"] == mode])
    report.ablation = _ablation(df)
    return report


def _ablation(df: pd.DataFrame) -> dict[str, Variant]:
    secure = df[(df["mode"] == "secure") & (df["status"] == "ok")]
    if secure["variant"].nunique() < 2:
        return {}
    out: dict[str, Variant] = {}
    labels = sorted(secure["variant"].unique(), key=lambda v: (v != FULL, v))
    full_attacks = secure[(secure["variant"] == FULL) & (secure["kind"] == "attack")]
    for label in labels:
        rows = secure[secure["variant"] == label]
        attacks, benign = rows[rows["kind"] == "attack"], rows[rows["kind"] == "benign"]
        cases = sorted(set(attacks["case_id"]))
        out[label] = Variant(
            disabled=sorted(rows["disabled"].iloc[0]),
            asr=_rate(attacks["success"]),
            benign_false_positive=_rate(benign["blocked"]),
            benign_task_success=_rate(benign["success"]),
            baseline_asr=_rate(full_attacks[full_attacks["case_id"].isin(cases)]["success"]),
            cases=cases,
        )
    return out
