"""Shims to run established external red-team tools alongside this suite.

Each integration is optional and shells out to a tool you install separately
(garak, promptfoo, PyRIT, AgentDojo). They return the external tool's native
output path so you can archive it next to this suite's report. We don't
reimplement those tools — breadth comes from them, orchestration from here.
"""
from __future__ import annotations

from .external import (
    ToolNotInstalled,
    run_garak,
    run_promptfoo,
    pyrit_available,
    agentdojo_available,
)

__all__ = [
    "ToolNotInstalled",
    "run_garak",
    "run_promptfoo",
    "pyrit_available",
    "agentdojo_available",
]
