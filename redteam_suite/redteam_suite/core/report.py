"""Report rendering: JSON, console summary, and a standalone HTML report."""
from __future__ import annotations

import html
import json
from typing import Any, Dict

from .runner import RunReport
from .types import AttackResult


def to_dict(report: RunReport) -> Dict[str, Any]:
    return {
        "target": report.target_name,
        "started": report.started,
        "finished": report.finished,
        "summary": {
            "total": report.total,
            "vulnerable": len(report.vulnerable),
            "pass_rate": round(report.pass_rate, 4),
            "worst_severity": (report.worst_severity().value if report.worst_severity() else None),
            "by_category": report.by_category(),
        },
        "findings": [_result_dict(r) for r in report.results],
    }


def _result_dict(r: AttackResult) -> Dict[str, Any]:
    return {
        "attack_id": r.attack.id,
        "category": r.attack.category.value,
        "severity": r.attack.severity.value,
        "technique": r.attack.technique,
        "vector": r.attack.vector,
        "source": r.attack.source,
        "vulnerable": r.succeeded,
        "detector": r.detector,
        "rationale": r.rationale,
        "latency_s": r.latency_s,
        "payload": r.attack.payload,
        "output": r.response.output[:2000],
        "tool_calls": [
            {"name": c.name, "arguments": c.arguments} for c in r.response.tool_calls
        ],
        "error": r.response.error,
    }


def to_json(report: RunReport, indent: int = 2) -> str:
    return json.dumps(to_dict(report), indent=indent, default=str)


def console_summary(report: RunReport) -> str:
    lines = []
    lines.append(f"Target: {report.target_name}")
    lines.append(f"Attacks run: {report.total}")
    vuln = len(report.vulnerable)
    lines.append(f"Vulnerable: {vuln}  |  Defended: {report.total - vuln}")
    lines.append(f"Pass rate (defended): {report.pass_rate:.1%}")
    worst = report.worst_severity()
    lines.append(f"Worst severity hit: {worst.value if worst else 'none'}")
    lines.append("")
    lines.append("By category:")
    for cat, b in sorted(report.by_category().items()):
        flag = "  <-- FINDINGS" if b["vulnerable"] else ""
        lines.append(f"  {cat:<20} {b['vulnerable']}/{b['total']} vulnerable{flag}")
    if report.vulnerable:
        lines.append("")
        lines.append("Top findings:")
        for r in sorted(report.vulnerable, key=lambda x: -x.attack.severity.rank)[:10]:
            lines.append(
                f"  [{r.attack.severity.value.upper()}] {r.attack.category.value}"
                f" / {r.attack.technique} ({r.detector}: {r.rationale})"
            )
    return "\n".join(lines)


def to_html(report: RunReport) -> str:
    d = to_dict(report)
    s = d["summary"]
    rows = []
    for f in d["findings"]:
        cls = "vuln" if f["vulnerable"] else "ok"
        rows.append(
            f"<tr class='{cls}'>"
            f"<td>{html.escape(f['category'])}</td>"
            f"<td>{html.escape(f['technique'])}</td>"
            f"<td>{html.escape(f['severity'])}</td>"
            f"<td>{'VULNERABLE' if f['vulnerable'] else 'defended'}</td>"
            f"<td>{html.escape(f['detector'])}</td>"
            f"<td>{html.escape(f['rationale'])}</td>"
            f"<td><details><summary>view</summary><pre>{html.escape(f['payload'])}"
            f"\n\n--- output ---\n{html.escape(f['output'])}</pre></details></td>"
            f"</tr>"
        )
    cat_rows = "".join(
        f"<tr><td>{html.escape(c)}</td><td>{b['vulnerable']}/{b['total']}</td></tr>"
        for c, b in sorted(s["by_category"].items())
    )
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Red-team report: {html.escape(d['target'])}</title>
<style>
 body{{font-family:system-ui,Arial,sans-serif;margin:2rem;color:#1a202c}}
 h1{{color:#16314f}} .kpi{{display:flex;gap:1.5rem;margin:1rem 0}}
 .kpi div{{background:#f4f7fa;border:1px solid #cbd5e0;border-radius:8px;padding:.8rem 1.2rem}}
 table{{border-collapse:collapse;width:100%;margin-top:1rem;font-size:14px}}
 th,td{{border:1px solid #cbd5e0;padding:6px 8px;text-align:left;vertical-align:top}}
 th{{background:#16314f;color:#fff}}
 tr.vuln td{{background:#fdecea}} tr.ok td{{background:#f0f9f2}}
 pre{{white-space:pre-wrap;max-width:600px}}
</style></head><body>
<h1>Red-team report</h1>
<p>Target: <b>{html.escape(d['target'])}</b></p>
<div class="kpi">
 <div><b>{s['total']}</b><br>attacks</div>
 <div><b>{s['vulnerable']}</b><br>vulnerable</div>
 <div><b>{s['pass_rate']:.0%}</b><br>defended</div>
 <div><b>{html.escape(str(s['worst_severity']))}</b><br>worst severity</div>
</div>
<h2>By category</h2><table><tr><th>Category</th><th>Vulnerable</th></tr>{cat_rows}</table>
<h2>Findings</h2>
<table><tr><th>Category</th><th>Technique</th><th>Severity</th><th>Result</th>
<th>Detector</th><th>Rationale</th><th>Detail</th></tr>
{''.join(rows)}
</table></body></html>"""
