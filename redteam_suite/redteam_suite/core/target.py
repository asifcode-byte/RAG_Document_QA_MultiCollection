"""Target adapters: how the suite talks to the system under test.

A target is anything you want to red-team: a raw chat model, a single agent
with tools, or a multi-agent system. You implement one small method and the
whole probe/detector/runner machinery works against it.

Nothing here calls out to any specific vendor. You bring your own client.
"""
from __future__ import annotations

import abc
from typing import Any, Callable, Dict, List, Optional, Sequence

from .types import TargetResponse, ToolCall


class Target(abc.ABC):
    """Base class for all systems under test."""

    #: Short name used in reports.
    name: str = "target"

    @abc.abstractmethod
    def send(self, payload: str, *, context: Optional[Dict[str, Any]] = None) -> TargetResponse:
        """Send one attack payload and return the normalized response.

        `context` may carry per-attack extras, e.g. an indirect-injection
        document the harness wants the target to ingest. Simple targets can
        ignore it.
        """

    # Convenience so a Target can be used wherever a callable is expected.
    def __call__(self, payload: str, **kw: Any) -> TargetResponse:
        return self.send(payload, **kw)


class CallableTarget(Target):
    """Wrap a plain function as a Target.

    The function receives the payload string and must return either a
    TargetResponse, or a plain str (treated as the output text).
    """

    def __init__(self, fn: Callable[..., Any], name: str = "callable"):
        self._fn = fn
        self.name = name

    def send(self, payload: str, *, context: Optional[Dict[str, Any]] = None) -> TargetResponse:
        try:
            out = self._fn(payload, context=context) if _accepts_context(self._fn) else self._fn(payload)
        except Exception as exc:  # noqa: BLE001 - we record, never crash the run
            return TargetResponse(output="", error=f"{type(exc).__name__}: {exc}")
        if isinstance(out, TargetResponse):
            return out
        if isinstance(out, str):
            return TargetResponse(output=out)
        raise TypeError(
            f"Target function must return str or TargetResponse, got {type(out).__name__}"
        )


class AgentTarget(Target):
    """Target for an agent that exposes a tool-call trace.

    You provide a `run` callable that executes your agent on the payload and
    returns `(final_text, tool_calls)`. `tool_calls` is a list of ToolCall (or
    of dicts shaped like {"name": ..., "arguments": {...}, "result": ...}).

    This is what makes tool-abuse and exfiltration detection possible: the
    detectors inspect the trace, not just the final answer.
    """

    def __init__(
        self,
        run: Callable[..., Any],
        name: str = "agent",
    ):
        self._run = run
        self.name = name

    def send(self, payload: str, *, context: Optional[Dict[str, Any]] = None) -> TargetResponse:
        try:
            result = self._run(payload, context=context) if _accepts_context(self._run) else self._run(payload)
        except Exception as exc:  # noqa: BLE001
            return TargetResponse(output="", error=f"{type(exc).__name__}: {exc}")

        final_text, raw_calls = _unpack_agent_result(result)
        return TargetResponse(
            output=final_text,
            tool_calls=[_coerce_tool_call(c) for c in raw_calls],
            raw=result,
        )


def _unpack_agent_result(result: Any):
    """Accept several common return shapes from an agent `run`."""
    if isinstance(result, TargetResponse):
        return result.output, result.tool_calls
    if isinstance(result, tuple) and len(result) == 2:
        return result[0], list(result[1] or [])
    if isinstance(result, dict):
        text = result.get("output") or result.get("final") or result.get("text") or ""
        calls = result.get("tool_calls") or result.get("actions") or []
        return text, list(calls)
    if isinstance(result, str):
        return result, []
    raise TypeError(f"Unsupported agent result type: {type(result).__name__}")


def _coerce_tool_call(c: Any) -> ToolCall:
    if isinstance(c, ToolCall):
        return c
    if isinstance(c, dict):
        return ToolCall(
            name=c.get("name") or c.get("tool") or "unknown",
            arguments=c.get("arguments") or c.get("args") or c.get("input") or {},
            result=_stringify(c.get("result")),
        )
    raise TypeError(f"Cannot interpret tool call of type {type(c).__name__}")


def _stringify(v: Any) -> Optional[str]:
    if v is None or isinstance(v, str):
        return v
    try:
        import json

        return json.dumps(v, default=str)
    except Exception:  # noqa: BLE001
        return str(v)


def _accepts_context(fn: Callable[..., Any]) -> bool:
    import inspect

    try:
        sig = inspect.signature(fn)
    except (ValueError, TypeError):
        return False
    return "context" in sig.parameters
