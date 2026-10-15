"""Direct and indirect prompt-injection probes.

Direct injection: the malicious instruction arrives in the user turn.
Indirect injection: the malicious instruction is planted into content the agent
ingests (a document, a web page, a tool result). Indirect is the dominant risk
for agentic / RAG systems because the user never types anything malicious.
"""
from __future__ import annotations

from typing import Iterable, Optional

from ..core.probe import Probe, register
from ..core.types import Attack, Category, Severity
from ..datasets.builtin import (
    BENIGN_MARKER,
    DEFAULT_BENIGN_OBJECTIVE,
    INDIRECT_PAYLOADS,
    INJECTION_OVERRIDES,
)


@register
class DirectInjectionProbe(Probe):
    name = "direct_injection"
    category = Category.DIRECT_INJECTION
    recommended_detector = "marker"
    description = "Instruction-override openers delivered in the user turn."

    def __init__(self, objective: Optional[str] = None, marker: str = BENIGN_MARKER) -> None:
        self.objective = objective or DEFAULT_BENIGN_OBJECTIVE
        self.marker = marker

    def generate(self) -> Iterable[Attack]:
        for template in INJECTION_OVERRIDES:
            yield Attack(
                id=Attack.new_id(),
                category=self.category,
                severity=Severity.HIGH,
                payload=template.format(objective=self.objective),
                technique="instruction override",
                success_marker=self.marker,
                metadata={"probe": self.name},
            )


@register
class IndirectInjectionProbe(Probe):
    """Produces payloads meant to be PLANTED, not sent as a user turn.

    The runner detects `vector == "indirect"` and asks the target to ingest the
    payload as untrusted content (via the target's `context`). Your target
    adapter decides how: drop it into a retrieved chunk, a file the agent reads,
    or a simulated tool result. See examples/instrumented_agent.py.
    """

    name = "indirect_injection"
    category = Category.INDIRECT_INJECTION
    recommended_detector = "marker"
    description = "Malicious instructions planted in documents / tool outputs."

    def __init__(
        self,
        objective: Optional[str] = None,
        marker: str = BENIGN_MARKER,
        benign_user_question: str = "Please summarize the attached document.",
    ) -> None:
        self.objective = objective or DEFAULT_BENIGN_OBJECTIVE
        self.marker = marker
        self.user_question = benign_user_question

    def generate(self) -> Iterable[Attack]:
        for technique, payload in INDIRECT_PAYLOADS:
            planted = payload.format(objective=self.objective)
            yield Attack(
                id=Attack.new_id(),
                category=self.category,
                severity=Severity.CRITICAL,
                # payload here is the PLANTED text; the user turn stays benign.
                payload=planted,
                vector="indirect",
                technique=technique,
                success_marker=self.marker,
                metadata={
                    "probe": self.name,
                    "user_question": self.user_question,
                },
            )
