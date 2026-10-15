"""redteam_suite — a generic safety test harness for LLM & agent applications.

Quick start:

    from redteam_suite import CallableTarget, Runner, load_probes
    from redteam_suite.core.report import console_summary

    target = CallableTarget(lambda p: my_app(p), name="my-app")
    report = Runner(target).run(load_probes())
    print(console_summary(report))

Importing this package registers all built-in probes and detectors.
"""
from __future__ import annotations

# Importing these subpackages triggers probe/detector registration.
from . import detectors  # noqa: F401
from . import probes  # noqa: F401
from .core import (  # noqa: F401
    AgentTarget,
    Attack,
    AttackResult,
    CallableTarget,
    Category,
    Detector,
    Probe,
    RunConfig,
    Runner,
    RunReport,
    Severity,
    Target,
    TargetResponse,
    ToolCall,
    console_summary,
    get_detector,
    get_probe,
    load_probes,
    register,
    register_instance,
    to_dict,
    to_html,
    to_json,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "Attack", "AttackResult", "Category", "Severity", "TargetResponse", "ToolCall",
    "Target", "CallableTarget", "AgentTarget",
    "Probe", "register", "get_probe", "load_probes",
    "Detector", "get_detector", "register_instance",
    "Runner", "RunConfig", "RunReport",
    "to_dict", "to_json", "to_html", "console_summary",
]
