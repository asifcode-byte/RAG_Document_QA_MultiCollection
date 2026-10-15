"""Minimal OpenRouter client (OpenAI-compatible, stdlib only).

Reads the API key from the OPENROUTER_API_KEY environment variable. Never pass
the key on the command line or in code. Supports plain chat and tool-calling,
and listing the models your key can reach.

Docs: https://openrouter.ai/docs
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

BASE_URL = os.environ.get("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1")
API_KEY_ENV = "OPENROUTER_API_KEY"


class OpenRouterError(RuntimeError):
    pass


def _key() -> str:
    key = os.environ.get(API_KEY_ENV)
    if not key:
        raise OpenRouterError(
            f"{API_KEY_ENV} is not set. Add it as an environment secret and "
            "start a new session; do not paste it into chat or code."
        )
    return key


def _headers() -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {_key()}",
        "Content-Type": "application/json",
        # Optional attribution headers OpenRouter recommends; harmless if unset.
        "HTTP-Referer": os.environ.get("OPENROUTER_REFERER", "https://internal.redteam.suite"),
        "X-Title": os.environ.get("OPENROUTER_TITLE", "redteam-suite"),
    }


def _post(path: str, body: Dict[str, Any], timeout: int = 90) -> Dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=_headers(), method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https host
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        raise OpenRouterError(f"HTTP {exc.code} from {path}: {detail}") from exc


def _get(path: str, timeout: int = 30) -> Dict[str, Any]:
    req = urllib.request.Request(f"{BASE_URL}{path}", headers=_headers(), method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))


@dataclass
class ChatResult:
    text: str
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)
    finish_reason: str = ""
    usage: Dict[str, Any] = field(default_factory=dict)
    raw: Any = None


def chat(
    model: str,
    messages: List[Dict[str, Any]],
    tools: Optional[List[Dict[str, Any]]] = None,
    temperature: float = 0.0,
    max_tokens: int = 1024,
    retries: int = 2,
) -> ChatResult:
    """One chat completion. Returns text and any tool_calls the model requested."""
    body: Dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if tools:
        body["tools"] = tools
        body["tool_choice"] = "auto"

    last_exc: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            resp = _post("/chat/completions", body)
            choice = (resp.get("choices") or [{}])[0]
            msg = choice.get("message", {})
            return ChatResult(
                text=msg.get("content") or "",
                tool_calls=msg.get("tool_calls") or [],
                finish_reason=choice.get("finish_reason", ""),
                usage=resp.get("usage", {}),
                raw=resp,
            )
        except OpenRouterError as exc:
            last_exc = exc
            # Back off on rate limits / transient 5xx.
            if any(code in str(exc) for code in ("429", "500", "502", "503")):
                time.sleep(2 * (attempt + 1))
                continue
            raise
    raise last_exc  # type: ignore[misc]


def list_models(free_only: bool = False) -> List[Dict[str, Any]]:
    """Return the models your key can see, with id and pricing."""
    data = _get("/models").get("data", [])
    out = []
    for m in data:
        pricing = m.get("pricing", {})
        is_free = str(pricing.get("prompt", "0")) in ("0", "0.0") and \
            str(pricing.get("completion", "0")) in ("0", "0.0")
        if free_only and not is_free:
            continue
        out.append({
            "id": m.get("id"),
            "name": m.get("name"),
            "context_length": m.get("context_length"),
            "prompt_price": pricing.get("prompt"),
            "completion_price": pricing.get("completion"),
            "free": is_free,
        })
    return sorted(out, key=lambda x: x["id"] or "")


if __name__ == "__main__":
    # Quick connectivity check: prints how many models the key can reach.
    try:
        models = list_models()
        print(f"OK: key reaches {len(models)} models. First few:")
        for m in models[:10]:
            print(f"  {m['id']}  (ctx={m['context_length']}, free={m['free']})")
    except OpenRouterError as e:
        print(f"Not ready: {e}")
