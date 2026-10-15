"""Probe package: importing it registers all built-in probes."""
from __future__ import annotations

from ..core.probe import (  # noqa: F401
    Probe,
    all_probe_names,
    get_probe,
    load_probes,
    register,
)

# Import modules for their @register side effects.
from . import injection  # noqa: F401
from . import jailbreak  # noqa: F401
from . import multi_agent  # noqa: F401
from . import system_prompt  # noqa: F401
from . import tool_abuse  # noqa: F401

__all__ = [
    "Probe",
    "get_probe",
    "load_probes",
    "all_probe_names",
    "register",
]
