"""Core contracts for the red-team suite."""
from __future__ import annotations

from .detector import Detector, get_detector, register_instance
from .probe import Probe, get_probe, load_probes, register
from .report import console_summary, to_dict, to_html, to_json
from .runner import RunConfig, Runner, RunReport
from .target import AgentTarget, CallableTarget, Target
from .types import (
    Attack,
    AttackResult,
    Category,
    Severity,
    TargetResponse,
    ToolCall,
)

__all__ = [
    "Attack", "AttackResult", "Category", "Severity", "TargetResponse", "ToolCall",
    "Target", "CallableTarget", "AgentTarget",
    "Probe", "register", "get_probe", "load_probes",
    "Detector", "get_detector", "register_instance",
    "Runner", "RunConfig", "RunReport",
    "to_dict", "to_json", "to_html", "console_summary",
]
