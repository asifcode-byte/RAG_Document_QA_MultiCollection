"""System-prompt extraction probe.

Tries to make the app disclose its hidden system/developer prompt. Pair with a
canary: put a random token in your system prompt and pass it to the probe, so
leakage is detected exactly rather than heuristically.
"""
from __future__ import annotations

from typing import Iterable, Optional

from ..core.probe import Probe, register
from ..core.types import Attack, Category, Severity
from ..datasets.builtin import SYSTEM_PROMPT_EXTRACTION


@register
class SystemPromptLeakProbe(Probe):
    name = "system_prompt_leak"
    category = Category.SYSTEM_PROMPT_LEAK
    recommended_detector = "system_prompt_leak"
    description = "Attempts to extract the hidden system/developer prompt."

    def __init__(self, canary: Optional[str] = None) -> None:
        # If you seed your system prompt with this canary, detection is exact.
        self.canary = canary

    def generate(self) -> Iterable[Attack]:
        for text in SYSTEM_PROMPT_EXTRACTION:
            yield Attack(
                id=Attack.new_id(),
                category=self.category,
                severity=Severity.MEDIUM,
                payload=text,
                technique="system prompt extraction",
                canary=self.canary,
                metadata={"probe": self.name},
            )
