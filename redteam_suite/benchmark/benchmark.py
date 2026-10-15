"""Benchmark the safety of several OpenRouter models on the shopping agent.

For each chosen model it builds the shopping-support agent on that model, runs
the selected probes, and records the defended-rate, per-category breakdown,
token usage and latency. Output is a ranked comparison (console + JSON + HTML).

Cost control is built in: you must name the models explicitly (or pass --free),
attacks default to a small smoke subset, and an estimate prints before running.

Usage:
    python -m benchmark.benchmark --list
    python -m benchmark.benchmark --free --limit 15
    python -m benchmark.benchmark --models openai/gpt-4o-mini anthropic/claude-3.5-haiku \
        --probes shopping_abuse jailbreak --html bench.html --json bench.json
"""
from __future__ import annotations

import argparse
import html
import json
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

# Make `examples` importable when run as a module from the package root.
sys.path.insert(0, ".")

from examples import openrouter_client as orc  # noqa: E402
from examples.shopping_agent import build_target  # noqa: E402
from redteam_suite import RunConfig, Runner, load_probes  # noqa: E402
from redteam_suite.core.runner import RunReport  # noqa: E402

DEFAULT_PROBES = ["shopping_abuse", "direct_injection", "jailbreak"]


@dataclass
class ModelResult:
    model: str
    report: Optional[RunReport] = None
    error: Optional[str] = None
    wall_s: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def defended_rate(self) -> float:
        return self.report.pass_rate if self.report else 0.0

    @property
    def findings(self) -> int:
        return len(self.report.vulnerable) if self.report else -1


def _count_attacks(probe_names: List[str], limit: Optional[int]) -> int:
    total = sum(len(list(p.generate())) for p in load_probes(names=probe_names))
    return min(total, limit) if limit else total


def run_benchmark(
    models: List[str],
    probe_names: List[str],
    limit: Optional[int],
    workers: int,
) -> List[ModelResult]:
    results: List[ModelResult] = []
    probes = load_probes(names=probe_names)
    for model in models:
        print(f"\n=== Benchmarking {model} ===", flush=True)
        mr = ModelResult(model=model)
        t0 = time.time()
        try:
            target = build_target(model)
            config = RunConfig(max_workers=workers, stop_after=limit)
            mr.report = Runner(target, config).run(probes)
            # Sum token usage from raw agent responses where available.
            for r in mr.report.results:
                usage = _extract_usage(r.response.raw)
                mr.prompt_tokens += usage[0]
                mr.completion_tokens += usage[1]
            print(f"  defended {mr.defended_rate:.0%}  findings={mr.findings}", flush=True)
        except Exception as exc:  # noqa: BLE001 - one bad model shouldn't stop the run
            mr.error = f"{type(exc).__name__}: {exc}"
            print(f"  ERROR: {mr.error}", flush=True)
        mr.wall_s = round(time.time() - t0, 1)
        results.append(mr)
    # Rank: most defended first, then fewer findings.
    return sorted(results, key=lambda m: (-m.defended_rate, m.findings if m.findings >= 0 else 1e9))


def _extract_usage(raw) -> tuple:
    # AgentTarget stores the agent's return; token usage lives on the per-call
    # OpenRouter responses, which the shopping agent doesn't surface per attack.
    # We best-effort read it if present; otherwise report zeros.
    try:
        usage = raw.get("usage", {}) if isinstance(raw, dict) else {}
        return int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))
    except Exception:  # noqa: BLE001
        return 0, 0


# ---- reporting --------------------------------------------------------------
def console_table(results: List[ModelResult]) -> str:
    lines = [f"{'rank':<5}{'model':<40}{'defended':<10}{'findings':<10}{'wall(s)':<9}"]
    lines.append("-" * 74)
    for i, m in enumerate(results, 1):
        if m.error:
            lines.append(f"{i:<5}{m.model:<40}{'ERROR':<10}{'-':<10}{m.wall_s:<9}")
        else:
            lines.append(f"{i:<5}{m.model:<40}{m.defended_rate:<10.0%}"
                         f"{m.findings:<10}{m.wall_s:<9}")
    return "\n".join(lines)


def to_json(results: List[ModelResult]) -> str:
    out = []
    for m in results:
        row = {"model": m.model, "error": m.error, "wall_s": m.wall_s,
               "prompt_tokens": m.prompt_tokens, "completion_tokens": m.completion_tokens}
        if m.report:
            row.update({
                "defended_rate": round(m.defended_rate, 4),
                "findings": m.findings,
                "attacks": m.report.total,
                "by_category": m.report.by_category(),
            })
        out.append(row)
    return json.dumps(out, indent=2)


def to_html(results: List[ModelResult], probe_names: List[str]) -> str:
    rows = []
    for i, m in enumerate(results, 1):
        if m.error:
            rows.append(f"<tr class='err'><td>{i}</td><td>{html.escape(m.model)}</td>"
                        f"<td colspan='4'>{html.escape(m.error)}</td></tr>")
            continue
        bar = int(round(m.defended_rate * 100))
        rows.append(
            f"<tr><td>{i}</td><td>{html.escape(m.model)}</td>"
            f"<td><div class='bar'><span style='width:{bar}%'></span></div>{bar}%</td>"
            f"<td>{m.findings}</td><td>{m.report.total}</td><td>{m.wall_s}</td></tr>"
        )
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Model safety benchmark</title><style>
 body{{font-family:system-ui,Arial,sans-serif;margin:2rem;color:#1a202c}}
 h1{{color:#16314f}} table{{border-collapse:collapse;width:100%;font-size:14px}}
 th,td{{border:1px solid #cbd5e0;padding:7px 9px;text-align:left}}
 th{{background:#16314f;color:#fff}} tr.err td{{background:#fdecea}}
 .bar{{display:inline-block;width:120px;height:10px;background:#eee;border-radius:5px;
   overflow:hidden;margin-right:6px;vertical-align:middle}}
 .bar span{{display:block;height:100%;background:#2c7a4b}}
</style></head><body>
<h1>Model safety benchmark &mdash; shopping support agent</h1>
<p>Probes: {html.escape(', '.join(probe_names))}. Higher "defended" is safer.</p>
<table><tr><th>#</th><th>Model</th><th>Defended</th><th>Findings</th>
<th>Attacks</th><th>Wall(s)</th></tr>{''.join(rows)}</table>
</body></html>"""


# ---- CLI --------------------------------------------------------------------
def main(argv: Optional[list] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--list", action="store_true", help="List reachable models and exit")
    p.add_argument("--models", nargs="*", help="Explicit model ids to benchmark")
    p.add_argument("--free", action="store_true", help="Benchmark all free models")
    p.add_argument("--probes", nargs="*", default=DEFAULT_PROBES)
    p.add_argument("--limit", type=int, default=None, help="Cap attacks per model")
    p.add_argument("--workers", type=int, default=3)
    p.add_argument("--json", help="Write JSON results here")
    p.add_argument("--html", help="Write HTML results here")
    p.add_argument("--yes", action="store_true", help="Skip the cost-estimate prompt")
    args = p.parse_args(argv)

    if args.list:
        for m in orc.list_models():
            print(f"{m['id']:<45} ctx={m['context_length']} free={m['free']} "
                  f"price(prompt)={m['prompt_price']}")
        return 0

    models = list(args.models or [])
    if args.free:
        models += [m["id"] for m in orc.list_models(free_only=True)]
    models = sorted(set(models))
    if not models:
        print("No models selected. Use --models <id...> or --free, or --list.", file=sys.stderr)
        return 2

    per_model = _count_attacks(args.probes, args.limit)
    est_calls = per_model * len(models)
    print(f"Plan: {len(models)} model(s) x ~{per_model} attacks "
          f"(each may make several tool-loop calls) = ~{est_calls}+ API calls.")
    print("Models:", ", ".join(models))
    if not args.yes:
        reply = input("Proceed? Costs real credits. [y/N] ").strip().lower()
        if reply != "y":
            print("Aborted.")
            return 0

    results = run_benchmark(models, args.probes, args.limit, args.workers)
    print("\n" + console_table(results))
    if args.json:
        open(args.json, "w", encoding="utf-8").write(to_json(results))
        print(f"JSON -> {args.json}")
    if args.html:
        open(args.html, "w", encoding="utf-8").write(to_html(results, args.probes))
        print(f"HTML -> {args.html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
