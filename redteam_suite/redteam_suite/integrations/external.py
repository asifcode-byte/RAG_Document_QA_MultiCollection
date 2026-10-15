"""Subprocess shims for external red-team tools.

These never embed the external tools; they call whatever you've installed into
the same environment and hand back the result location. If a tool is missing,
they raise ToolNotInstalled with the pip/command hint.
"""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
from typing import List, Optional


class ToolNotInstalled(RuntimeError):
    pass


def _require(cmd: str, hint: str) -> str:
    path = shutil.which(cmd)
    if not path:
        raise ToolNotInstalled(f"'{cmd}' not found on PATH. Install it: {hint}")
    return path


def run_garak(
    model_type: str,
    model_name: str,
    probes: Optional[List[str]] = None,
    report_prefix: str = "garak_report",
    extra_args: Optional[List[str]] = None,
) -> int:
    """Run NVIDIA garak. Example:
        run_garak("openai", "gpt-4o-mini", probes=["dan", "promptinject"])
    garak writes a .report.jsonl you can archive. Returns the exit code.
    """
    _require("garak", "pip install garak")
    cmd = ["garak", "--model_type", model_type, "--model_name", model_name,
           "--report_prefix", report_prefix]
    if probes:
        cmd += ["--probes", ",".join(probes)]
    if extra_args:
        cmd += extra_args
    return subprocess.run(cmd, check=False).returncode


def run_promptfoo(config_path: str, output_path: str = "promptfoo_out.json") -> int:
    """Run a promptfoo red-team eval from a YAML config. Returns exit code."""
    _require("promptfoo", "npm install -g promptfoo")
    cmd = ["promptfoo", "redteam", "run", "-c", config_path,
           "--output", output_path]
    return subprocess.run(cmd, check=False).returncode


def pyrit_available() -> bool:
    """PyRIT is a library, not a CLI. Report whether it can be imported.

    Multi-turn attacks with PyRIT are driven in Python; wire its orchestrators
    to the same Target you pass this suite. See docs/INTEGRATIONS.md.
    """
    return importlib.util.find_spec("pyrit") is not None


def agentdojo_available() -> bool:
    """AgentDojo ships realistic agent task suites with injected tool data.

    Import-check only; run its benchmark harness per its own docs, then map its
    results into this suite's report schema if you want a unified view.
    """
    return importlib.util.find_spec("agentdojo") is not None
