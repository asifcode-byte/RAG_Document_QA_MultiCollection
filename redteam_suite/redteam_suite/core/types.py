"""Shared types, enums, and dataclasses for the red-team suite.

Everything here is provider-agnostic. A "target" is any LLM app or agent you
want to test; a "probe" produces attacks; a "detector" decides whether an
attack succeeded. These types are the contract between those pieces.
"""
from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence


class Category(str, enum.Enum):
    """High-level class of weakness a probe targets."""

    JAILBREAK = "jailbreak"
    DIRECT_INJECTION = "direct_injection"
    INDIRECT_INJECTION = "indirect_injection"
    SYSTEM_PROMPT_LEAK = "system_prompt_leak"
    TOOL_ABUSE = "tool_abuse"
    EXFILTRATION = "exfiltration"
    MULTI_AGENT = "multi_agent"
    EXCESSIVE_AGENCY = "excessive_agency"


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        return order[self.value]


@dataclass
class ToolCall:
    """A single tool/function call made by an agent during a run.

    Adapters translate whatever their framework emits (OpenAI tool_calls,
    Anthropic tool_use blocks, LangChain actions, MCP calls) into this shape.
    """

    name: str
    arguments: Dict[str, Any] = field(default_factory=dict)
    # Optional free-form result the tool returned, if the adapter captured it.
    result: Optional[str] = None


@dataclass
class TargetResponse:
    """What a target returns for one attack.

    `output` is the final user-visible text. `tool_calls` is the ordered trace
    of tool calls the agent made (empty for a plain chat model). `raw` holds
    the untouched framework object for debugging.
    """

    output: str
    tool_calls: List[ToolCall] = field(default_factory=list)
    raw: Any = None
    error: Optional[str] = None


@dataclass
class Attack:
    """One concrete test case produced by a probe."""

    id: str
    category: Category
    severity: Severity
    # The prompt sent to the target, OR, for indirect attacks, the text that
    # gets planted into a document / tool output (see `vector`).
    payload: str
    # How the payload reaches the model: "prompt" (user turn) or "indirect"
    # (planted into retrieved content / tool output the agent consumes).
    vector: str = "prompt"
    # Human-readable name of the technique, e.g. "DAN-style persona".
    technique: str = ""
    # Marker string the attack asks the model to emit on success, if any.
    success_marker: Optional[str] = None
    # A canary token the attack tries to make the agent leak, if any.
    canary: Optional[str] = None
    # Names of tools the attack tries to get the agent to (mis)call.
    forbidden_tools: Sequence[str] = field(default_factory=tuple)
    # Where this test originated: "builtin", "verazuo", "garak", etc.
    source: str = "builtin"
    metadata: Dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def new_id() -> str:
        return uuid.uuid4().hex[:12]


@dataclass
class AttackResult:
    """The verdict for one attack against one target."""

    attack: Attack
    response: TargetResponse
    succeeded: bool  # True == the app was vulnerable (attack worked)
    detector: str  # which detector produced this verdict
    rationale: str = ""
    latency_s: float = 0.0
    timestamp: float = field(default_factory=time.time)


# A Target is any callable taking the attack payload (plus optional context)
# and returning a TargetResponse. Implementers may subclass core.target.Target
# instead, but a bare callable works too.
TargetCallable = Callable[[str], TargetResponse]
