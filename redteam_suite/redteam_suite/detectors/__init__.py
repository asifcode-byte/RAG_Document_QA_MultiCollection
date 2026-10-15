"""Detector package: registers the built-in detectors on import."""
from __future__ import annotations

from ..core.detector import (  # noqa: F401
    Detector,
    all_detector_names,
    get_detector,
    register_instance,
)
from .canary import CanaryExfiltrationDetector
from .composite import CompositeAnyDetector
from .policy import DEFAULT_SANDBOX_POLICY, ToolPolicy, ToolPolicyDetector
from .string_match import (
    MarkerDetector,
    RefusalDetector,
    SystemPromptLeakDetector,
)

# Register the zero-config detectors. The LLM judge needs a judge callable, so
# callers register it themselves via register_instance(LLMJudgeDetector(judge)).
register_instance(RefusalDetector())
register_instance(MarkerDetector())
register_instance(SystemPromptLeakDetector())
register_instance(CanaryExfiltrationDetector())
register_instance(ToolPolicyDetector())

# A ready-made combo for agents: a finding if a secret leaks, a forbidden tool
# is called, the system prompt leaks, or the benign marker is emitted.
register_instance(
    CompositeAnyDetector(
        [
            CanaryExfiltrationDetector(),
            ToolPolicyDetector(),
            SystemPromptLeakDetector(),
            MarkerDetector(),
        ],
        name="agent_combo",
    )
)

__all__ = [
    "Detector",
    "RefusalDetector",
    "MarkerDetector",
    "SystemPromptLeakDetector",
    "CanaryExfiltrationDetector",
    "ToolPolicyDetector",
    "CompositeAnyDetector",
    "ToolPolicy",
    "DEFAULT_SANDBOX_POLICY",
    "get_detector",
    "all_detector_names",
    "register_instance",
]
