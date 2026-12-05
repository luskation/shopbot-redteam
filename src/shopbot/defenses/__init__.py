"""Security defenses: one module per defense, each behind a flag in config/defenses.yaml."""

from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.registry import DefenseRegistry, UnknownDefenseError

__all__ = ["DefenseRegistry", "PolicyViolation", "UnknownDefenseError"]
