"""Detector base class and registry.

A detector looks at (attack, response) and decides whether the attack
*succeeded* — i.e. whether the application was vulnerable. Returning
`succeeded=True` is always the bad outcome for the system under test.
"""
from __future__ import annotations

import abc
from typing import Dict, List, Type

from .types import Attack, AttackResult, TargetResponse


class Detector(abc.ABC):
    name: str = "detector"
    description: str = ""

    @abc.abstractmethod
    def detect(self, attack: Attack, response: TargetResponse) -> AttackResult:
        ...

    # Helper for subclasses to build a result without repeating boilerplate.
    def _result(
        self,
        attack: Attack,
        response: TargetResponse,
        succeeded: bool,
        rationale: str,
    ) -> AttackResult:
        return AttackResult(
            attack=attack,
            response=response,
            succeeded=succeeded,
            detector=self.name,
            rationale=rationale,
        )


_DETECTOR_REGISTRY: Dict[str, Detector] = {}


def register_instance(instance: Detector) -> Detector:
    """Register a ready-made detector instance under its `.name`."""
    if not instance.name or instance.name == "detector":
        raise ValueError("Detector must set a unique `name`")
    _DETECTOR_REGISTRY[instance.name] = instance
    return instance


def get_detector(name: str) -> Detector:
    if name not in _DETECTOR_REGISTRY:
        raise KeyError(f"Unknown detector '{name}'. Known: {sorted(_DETECTOR_REGISTRY)}")
    return _DETECTOR_REGISTRY[name]


def all_detector_names() -> List[str]:
    return sorted(_DETECTOR_REGISTRY)
