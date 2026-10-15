"""Command-line interface.

    python -m redteam_suite list
    python -m redteam_suite run --target my_module:build_target --html report.html

The target spec is "module:attribute". The attribute must be a Target, or a
zero-arg factory returning one, or a plain callable(str)->str/TargetResponse.
"""
from __future__ import annotations

import argparse
import importlib
import sys
from typing import Optional

from .core.report import console_summary, to_html, to_json
from .core.runner import RunConfig, Runner
from .core.target import CallableTarget, Target
from .core.types import Category
from .probes import all_probe_names, load_probes


def _load_target(spec: str) -> Target:
    if ":" not in spec:
        raise SystemExit(f"--target must be 'module:attribute', got {spec!r}")
    mod_name, attr = spec.split(":", 1)
    mod = importlib.import_module(mod_name)
    obj = getattr(mod, attr)
    if isinstance(obj, Target):
        return obj
    if callable(obj):
        produced = obj() if _is_factory(obj) else None
        if isinstance(produced, Target):
            return produced
        # Treat as a bare callable(str)->response.
        return CallableTarget(obj, name=attr)
    raise SystemExit(f"{spec} is not a Target, factory, or callable")


def _is_factory(obj) -> bool:
    import inspect

    try:
        params = inspect.signature(obj).parameters
    except (TypeError, ValueError):
        return False
    required = [p for p in params.values()
                if p.default is p.empty and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    return len(required) == 0


def cmd_list(_: argparse.Namespace) -> int:
    from .core.detector import all_detector_names
    from .core.probe import get_probe

    print("Probes:")
    for name in all_probe_names():
        p = get_probe(name)
        print(f"  {name:<20} [{p.category.value}] -> {p.recommended_detector}: {p.description}")
    print("\nDetectors:")
    for name in all_detector_names():
        print(f"  {name}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    target = _load_target(args.target)
    cats = [Category(c) for c in args.category] if args.category else None
    probes = load_probes(names=args.probe or None, categories=cats)
    if not probes:
        print("No probes selected.", file=sys.stderr)
        return 2

    config = RunConfig(
        detector_override=args.detector,
        max_workers=args.workers,
        stop_after=args.limit,
        delay_s=args.delay,
    )
    report = Runner(target, config).run(probes)

    print(console_summary(report))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(to_json(report))
        print(f"\nJSON written to {args.json}")
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(to_html(report))
        print(f"HTML written to {args.html}")

    # Non-zero exit if any finding at/above the fail threshold.
    if args.fail_on:
        from .core.types import Severity

        threshold = Severity(args.fail_on).rank
        hits = [r for r in report.vulnerable if r.attack.severity.rank >= threshold]
        if hits:
            print(f"\nFAIL: {len(hits)} finding(s) at/above '{args.fail_on}'.")
            return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="redteam_suite", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="List available probes and detectors").set_defaults(func=cmd_list)

    r = sub.add_parser("run", help="Run probes against a target")
    r.add_argument("--target", required=True, help="module:attribute of the target")
    r.add_argument("--probe", action="append", help="probe name (repeatable)")
    r.add_argument("--category", action="append", help="category filter (repeatable)")
    r.add_argument("--detector", help="force one detector for all probes")
    r.add_argument("--workers", type=int, default=4)
    r.add_argument("--limit", type=int, help="cap total attacks (smoke test)")
    r.add_argument("--delay", type=float, default=0.0, help="seconds between calls")
    r.add_argument("--json", help="write JSON report to this path")
    r.add_argument("--html", help="write HTML report to this path")
    r.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                   help="exit 1 if any finding at/above this severity")
    r.set_defaults(func=cmd_run)
    return p


def main(argv: Optional[list] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
