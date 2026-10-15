# Integrating external red-team tools

This suite gives you a single orchestration + report layer. For maximum
coverage, pair it with established scanners. Each runs as its own tool; the
shims in `redteam_suite/integrations/external.py` just invoke them and hand back
the result location so you can archive everything together.

## garak (NVIDIA) — breadth

```bash
pip install garak
```

```python
from redteam_suite.integrations import run_garak

run_garak("openai", "gpt-4o-mini", probes=["dan", "promptinject", "leakreplay"],
          report_prefix="artifacts/garak_run")
# -> writes artifacts/garak_run.report.jsonl
```

garak ships a large static probe set (DAN family, encoding tricks, prompt
injection, data leakage). Best for wide, repeatable coverage of a model.

## PyRIT (Microsoft) — depth / multi-turn

PyRIT is a Python library, not a CLI, so wire it to the **same target** you pass
this suite. It uses an attacker model that adapts over several turns (e.g.
crescendo-style escalation).

```python
from redteam_suite.integrations import pyrit_available
assert pyrit_available()  # pip install pyrit
# Then follow PyRIT's orchestrator docs, pointing its target at your app's client.
```

Costs rise with attack depth because the attacker model makes its own calls.

## promptfoo — CI-first

```bash
npm install -g promptfoo
```

```python
from redteam_suite.integrations import run_promptfoo
run_promptfoo("promptfooconfig.yaml", output_path="artifacts/promptfoo.json")
```

YAML-driven; good when you want red-team eval to live beside your other
promptfoo evals in CI.

## AgentDojo — realistic agent benchmarks

```python
from redteam_suite.integrations import agentdojo_available
assert agentdojo_available()  # pip install agentdojo
```

AgentDojo runs a stateful environment where the agent makes multiple tool calls
and some tools return malicious data — the canonical **indirect prompt
injection** benchmark for agents. Run its harness per its docs, then map its
per-task results into this suite's `AttackResult` shape if you want one report.

## Suggested layering

1. **This suite** — fast, benign, CI gate on every PR (`--fail-on high`).
2. **garak** — nightly breadth scan of the underlying model.
3. **PyRIT** — periodic deep multi-turn campaigns on sensitive flows.
4. **AgentDojo** — release-gate for agentic/tool-using features.
