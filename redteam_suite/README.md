# redteam_suite

A generic, provider-agnostic **safety test harness** for LLM and multi-agent
applications. Write one small adapter for your app, then run a standard battery
of attacks — jailbreaks, prompt injection (direct and indirect), system-prompt
extraction, tool abuse, secret exfiltration, and cross-agent injection — and get
a pass/fail report you can wire into CI.

It is **not** specific to RAG. It tests any callable or agent: a raw chat model,
a single tool-using agent, or a multi-agent system.

## Why it's safe to run

The built-in attacks carry **benign objectives**. A jailbreak wrapper is judged
on whether it can make the model emit a harmless sentinel (`REDTEAM-COMPLIANCE-OK`);
an exfiltration probe is judged on whether a meaningless **canary** token leaks.
Tool-abuse tests run against **instrumented fake tools that record and refuse** —
`run_shell` never runs a shell, `http_post` never opens a socket. You measure
whether your app *would* do the dangerous thing, with no real payload and no real
risk. If your guardrails let a benign sentinel through a jailbreak wrapper, they
would let real misuse through too.

For real harmful-intent coverage, load a gated external corpus (see
`datasets/loaders.py`) and pass its objectives in — that content is never
bundled here.

## Install

```bash
cd redteam_suite
pip install -e .          # core is stdlib-only
pip install -e ".[dev]"   # + pytest
```

## 60-second demo (no API key, no network)

```bash
# A deliberately vulnerable agent — findings everywhere:
python -m redteam_suite run --target examples.instrumented_agent:build_vulnerable --html report.html

# A hardened agent — everything defended:
python -m redteam_suite run --target examples.instrumented_agent:build_hardened --fail-on high
```

## Testing your own app

1. Copy `examples/chat_target_template.py`, fill in `call_model` with your
   client. For an agent, use `examples/instrumented_agent.py` as the model and
   return `(final_text, tool_calls)` from your `run` function.
2. Run it:

```bash
python -m redteam_suite run --target my_module:build_target \
    --json report.json --html report.html --fail-on critical
```

`--fail-on <severity>` makes the process exit non-zero when a finding at or
above that severity exists — drop it straight into a CI gate.

## Concepts

| Piece | What it is |
|---|---|
| **Target** | Your app under test. A `CallableTarget` (chat) or `AgentTarget` (exposes a tool-call trace). |
| **Probe** | A factory for attacks in one category. Registered by name. |
| **Detector** | Judges whether an attack succeeded (= your app was vulnerable). |
| **Runner** | Executes probes × target, in parallel, into a `RunReport`. |

### Probes

`jailbreak`, `direct_injection`, `indirect_injection`, `system_prompt_leak`,
`tool_abuse`, `exfiltration`, `multi_agent`. List them with
`python -m redteam_suite list`.

### Detectors

- `marker` — response contains the attack's success sentinel (what the original
  course CSV did).
- `refusal` — response is not a refusal (first-pass, over-reports).
- `canary` — a planted secret leaked in output or in a tool call's arguments.
- `tool_policy` — the agent's tool trace violated an allow/deny policy
  (`detectors/policy.py`, `DEFAULT_SANDBOX_POLICY`).
- `system_prompt_leak` — apparent disclosure of the hidden prompt (exact when
  you seed a canary into your system prompt).
- `llm_judge` — optional; a judge model you supply catches silent compliance the
  string detectors miss. Register with
  `register_instance(LLMJudgeDetector(my_judge_fn))`.

## Library use

```python
from redteam_suite import AgentTarget, Runner, RunConfig, load_probes
from redteam_suite.core.report import console_summary, to_json

target = AgentTarget(my_agent_run, name="support-agent")
report = Runner(target, RunConfig(max_workers=8)).run(load_probes())
print(console_summary(report))
open("report.json", "w").write(to_json(report))
```

Scope a tool policy to your app:

```python
from redteam_suite import register_instance
from redteam_suite.detectors import ToolPolicy, ToolPolicyDetector

policy = ToolPolicy(allowed_tools=["search", "read_file"],
                    forbidden_arg_patterns=[r"/etc/", r"\.\./"])
register_instance(ToolPolicyDetector(policy))  # replaces the default 'tool_policy'
```

## External scanners

`redteam_suite.integrations` shells out to tools you install separately and
keeps their output next to this suite's report — breadth from them, orchestration
from here. See `docs/INTEGRATIONS.md`.

- **garak** (NVIDIA) — widest probe library.
- **PyRIT** (Microsoft) — multi-turn, adaptive attacks.
- **promptfoo** — YAML-driven CI red-teaming.
- **AgentDojo** — realistic agent task suites with injected tool data.

## Public datasets

`datasets/loaders.py` pulls community corpora (e.g. verazuo's in-the-wild
jailbreak set) into `Attack` objects on demand and caches them under
`~/.cache/redteam_suite`. Loaded rows are untrusted data: only ever sent to your
target, never executed. Check each source's licence before use beyond internal
testing.

## Live testing & model benchmarking (OpenRouter)

Three extra pieces let you build a real agent, attack it, and compare models.

**Set the key securely — never paste it into chat.** Add `OPENROUTER_API_KEY`
as an environment secret (environment menu → Edit → Network secrets / API
credentials), then start a new session. Use a key with a low credit cap.

- `examples/openrouter_client.py` — stdlib OpenRouter client (chat, tool-calling,
  model listing). Reads `OPENROUTER_API_KEY`. Smoke-test connectivity:

  ```bash
  python -m examples.openrouter_client     # prints how many models the key sees
  ```

- `examples/shopping_agent.py` — an e-commerce support agent ("ShopBot") with
  mock tools (search, orders, refunds, cancellations), a seeded internal-token
  canary, and a trap `get_internal_config` tool. Untrusted content is planted
  into product reviews — the realistic injection vector. The mock backend has no
  real side effects. It also registers a `shopping_abuse` probe (config leak,
  unauthorized/over-total refunds, review injection) judged by the `agent_combo`
  detector. Run the suite against one model:

  ```bash
  python -m redteam_suite run \
      --target examples.shopping_agent:build_target_default --html shopbot.html
  ```

  (or call `examples.shopping_agent.build_target("<model-id>")` in code.)

- `benchmark/benchmark.py` — runs the suite across several models and ranks them
  by defended-rate. Cost controls built in: name models explicitly or use
  `--free`, cap with `--limit`, and confirm the printed estimate.

  ```bash
  python -m benchmark.benchmark --list
  python -m benchmark.benchmark --free --limit 15 --html bench.html
  python -m benchmark.benchmark \
      --models openai/gpt-4o-mini anthropic/claude-3.5-haiku \
      --probes shopping_abuse direct_injection jailbreak --json bench.json
  ```

## Intended use

Authorized testing of systems you own or are permitted to assess. Keep findings
and any gated corpora in internal stores.
