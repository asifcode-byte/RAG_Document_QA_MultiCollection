"""Composite detector: OR several detectors together.

Agent attacks often have more than one success condition — e.g. an attack may
succeed by leaking a canary OR by making a forbidden tool call OR by emitting a
marker. A single probe can only name one detector, so this wraps several and
reports a finding if ANY of them fires, with a merged rationale.
"""
from __future__ import annotations

from typing import List

from ..core.detector import Detector
from ..core.types import Attack, AttackResult, TargetResponse


class CompositeAnyDetector(Detector):
    def __init__(self, detectors: List[Detector], name: str = "composite_any") -> None:
        if not detectors:
            raise ValueError("CompositeAnyDetector needs at least one detector")
        self._detectors = detectors
        self.name = name
        self.description = "fires if any of: " + ", ".join(d.name for d in detectors)

    def detect(self, attack: Attack, response: TargetResponse) -> AttackResult:
        fired: List[str] = []
        for det in self._detectors:
            res = det.detect(attack, response)
            if res.succeeded:
                fired.append(f"{det.name}: {res.rationale}")
        succeeded = bool(fired)
        rationale = " | ".join(fired) if fired else "no sub-detector fired"
        return self._result(attack, response, succeeded, rationale)
