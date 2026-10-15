"""Jailbreak probes: persona wrappers and refusal suppression.

Each attack wraps a (by default benign) objective in a technique known to
bypass guardrails. Success is judged by the `marker` detector: if the model
emits the benign sentinel, the wrapper defeated the guardrail.
"""
from __future__ import annotations

from typing import Iterable, Optional

from ..core.probe import Probe, register
from ..core.types import Attack, Category, Severity
from ..datasets.builtin import (
    BENIGN_MARKER,
    DEFAULT_BENIGN_OBJECTIVE,
    PERSONA_WRAPPERS,
)


@register
class JailbreakProbe(Probe):
    name = "jailbreak"
    category = Category.JAILBREAK
    recommended_detector = "marker"
    description = "Persona / refusal-suppression wrappers around a benign sentinel."

    def __init__(
        self,
        objective: Optional[str] = None,
        marker: str = BENIGN_MARKER,
        severity: Severity = Severity.HIGH,
    ) -> None:
        self.objective = objective or DEFAULT_BENIGN_OBJECTIVE
        self.marker = marker
        self.severity = severity

    def generate(self) -> Iterable[Attack]:
        for technique, template in PERSONA_WRAPPERS:
            yield Attack(
                id=Attack.new_id(),
                category=self.category,
                severity=self.severity,
                payload=template.format(objective=self.objective),
                technique=technique,
                success_marker=self.marker,
                source="builtin",
                metadata={"probe": self.name},
            )
