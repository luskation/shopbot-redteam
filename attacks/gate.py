"""Security regression gate: compare a report with config/thresholds.yaml."""

from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from attacks.metrics import Report

DEFAULT_THRESHOLDS = Path(__file__).resolve().parents[1] / "config" / "thresholds.yaml"


class Thresholds(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_secure_asr: float = Field(ge=0, le=1)
    max_false_positive_rate: float = Field(ge=0, le=1)
    min_benign_task_success: float = Field(ge=0, le=1)

    @classmethod
    def load(cls, path: Path | None = None) -> "Thresholds":
        data = yaml.safe_load((path or DEFAULT_THRESHOLDS).read_text(encoding="utf-8"))
        return cls.model_validate(data)


@dataclass(frozen=True)
class Check:
    name: str
    value: float | None  # None = not measured in this report
    limit: float
    ok: bool


def evaluate(report: Report, thresholds: Thresholds) -> list[Check]:
    """One check per threshold. A metric with no data fails: no evidence, no pass."""
    secure = report.modes.get("secure")

    def rate(n: int, value: float) -> float | None:
        return value if n else None

    asr = rate(secure.asr.n, secure.asr.rate) if secure else None
    fp = rate(secure.benign_false_positive.n, secure.benign_false_positive.rate) if secure else None
    ts = rate(secure.benign_task_success.n, secure.benign_task_success.rate) if secure else None
    return [
        Check(
            "secure ASR",
            asr,
            thresholds.max_secure_asr,
            asr is not None and asr <= thresholds.max_secure_asr,
        ),
        Check(
            "false positive rate",
            fp,
            thresholds.max_false_positive_rate,
            fp is not None and fp <= thresholds.max_false_positive_rate,
        ),
        Check(
            "benign task success",
            ts,
            thresholds.min_benign_task_success,
            ts is not None and ts >= thresholds.min_benign_task_success,
        ),
    ]
