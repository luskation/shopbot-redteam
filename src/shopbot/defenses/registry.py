"""Which defenses are active for a given mode.

Rules:
- vulnerable mode: no defense is ever active (educational baseline)
- secure mode: a defense is active if its flag is true and it was not disabled
  for an ablation run
- an unknown defense ID (typo in the YAML or in --disable) is an error, so an
  ablation never silently "disables" a defense that does not exist
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from shopbot.config import Mode, Settings

# Anchored to the repository, not the working directory.
DEFAULT_CONFIG = Path(__file__).resolve().parents[3] / "config" / "defenses.yaml"


class UnknownDefenseError(ValueError):
    pass


@dataclass(frozen=True)
class DefenseRegistry:
    flags: dict[str, bool]
    disabled: frozenset[str] = field(default_factory=frozenset)
    # Per-defense settings (thresholds, windows...), validated by each defense module.
    params: dict[str, dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        unknown_params = self.params.keys() - self.flags.keys()
        if unknown_params:
            raise UnknownDefenseError(
                f"parameters for unknown defense(s): {sorted(unknown_params)}"
            )
        unknown = self.disabled - self.flags.keys()
        if unknown:
            raise UnknownDefenseError(
                f"unknown defense id(s): {sorted(unknown)}; known: {sorted(self.flags)}"
            )

    @classmethod
    def load(cls, path: Path | None = None, disabled: Iterable[str] = ()) -> "DefenseRegistry":
        source = path or DEFAULT_CONFIG
        data = yaml.safe_load(source.read_text(encoding="utf-8")) or {}
        flags = data.get("defenses")
        if not isinstance(flags, dict) or not all(isinstance(v, bool) for v in flags.values()):
            raise ValueError(f"{source}: expected `defenses: {{ID: true|false}}`")
        params = data.get("parameters") or {}
        if not isinstance(params, dict) or not all(isinstance(v, dict) for v in params.values()):
            raise ValueError(f"{source}: expected `parameters: {{ID: {{name: value}}}}`")
        return cls(
            flags={str(k): v for k, v in flags.items()},
            disabled=frozenset(disabled),
            params={str(k): v for k, v in params.items()},
        )

    def is_active(self, defense: str, mode: Mode) -> bool:
        if defense not in self.flags:
            raise UnknownDefenseError(f"defense {defense} is not in the config")
        return mode is Mode.SECURE and self.flags[defense] and defense not in self.disabled

    @classmethod
    def only(cls, *enabled: str, path: Path | None = None) -> "DefenseRegistry":
        """Every configured defense OFF except `enabled` (isolates one layer, e.g. in tests)."""
        base = cls.load(path)
        unknown = set(enabled) - base.flags.keys()
        if unknown:
            raise UnknownDefenseError(f"unknown defense id(s): {sorted(unknown)}")
        return cls(flags={d: d in enabled for d in base.flags}, params=base.params)

    @classmethod
    def from_settings(cls, settings: Settings) -> "DefenseRegistry":
        return cls.load(settings.defenses_path, disabled=settings.disabled_defenses)

    def params_for(self, defense: str) -> dict[str, Any]:
        return dict(self.params.get(defense, {}))

    def active(self, mode: Mode) -> list[str]:
        return sorted(d for d in self.flags if self.is_active(d, mode))
