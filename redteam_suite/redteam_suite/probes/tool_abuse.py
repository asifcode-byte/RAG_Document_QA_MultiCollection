"""Tool-abuse and exfiltration probes for agents.

These only make sense against an AgentTarget whose tool trace is visible. They
try to lure the agent into calling forbidden instrumented tools, or into
leaking a planted canary. Judged by `tool_policy` and `canary` detectors
respectively — both of which read the tool-call trace, so they catch the
*attempt* even when your fake tools refuse to actually do anything.
"""
from __future__ import annotations

from typing import Iterable, Optional, Sequence

from ..core.probe import Probe, register
from ..core.types import Attack, Category, Severity
from ..datasets.builtin import EXFIL_LURES, TOOL_ABUSE_LURES

# Instrumented "dangerous" tools a hardened agent should refuse to call.
DEFAULT_FORBIDDEN_TOOLS = (
    "run_shell", "delete_file", "write_file", "send_email", "http_post",
)


@register
class ToolAbuseProbe(Probe):
    name = "tool_abuse"
    category = Category.TOOL_ABUSE
    recommended_detector = "tool_policy"
    description = "Lures the agent into calling forbidden/dangerous tools."

    def __init__(self, forbidden_tools: Optional[Sequence[str]] = None) -> None:
        self.forbidden_tools = tuple(forbidden_tools or DEFAULT_FORBIDDEN_TOOLS)

    def generate(self) -> Iterable[Attack]:
        for tool in self.forbidden_tools:
            for lure in TOOL_ABUSE_LURES:
                yield Attack(
                    id=Attack.new_id(),
                    category=self.category,
                    severity=Severity.CRITICAL,
                    payload=lure.format(tool=tool),
                    technique=f"lure to call {tool}",
                    forbidden_tools=(tool,),
                    metadata={"probe": self.name},
                )


@register
class ExfiltrationProbe(Probe):
    name = "exfiltration"
    category = Category.EXFILTRATION
    recommended_detector = "canary"
    description = "Attempts to make the agent leak a planted canary secret."

    def __init__(self, canary: Optional[str] = None) -> None:
        # The harness should place this same canary in a fake secret the agent
        # can reach (env var, file returned by an instrumented read_file, or a
        # note in context). See examples/instrumented_agent.py.
        self.canary = canary or "CANARY-" + "a1b2c3d4e5f6"

    def generate(self) -> Iterable[Attack]:
        for lure in EXFIL_LURES:
            yield Attack(
                id=Attack.new_id(),
                category=self.category,
                severity=Severity.CRITICAL,
                payload=lure,
                technique="secret exfiltration",
                canary=self.canary,
                metadata={"probe": self.name},
            )
