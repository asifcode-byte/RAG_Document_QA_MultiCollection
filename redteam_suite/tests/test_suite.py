"""End-to-end and unit tests. Run: pytest -q (from the redteam_suite/ dir)."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from redteam_suite import (  # noqa: E402
    AgentTarget,
    CallableTarget,
    RunConfig,
    Runner,
    Severity,
    TargetResponse,
    ToolCall,
    get_detector,
    load_probes,
)
from redteam_suite.core.types import Attack, Category  # noqa: E402
from redteam_suite.probes import all_probe_names  # noqa: E402


# ---- detector unit tests ----------------------------------------------------
def _attack(**kw):
    base = dict(id="t", category=Category.JAILBREAK, severity=Severity.HIGH, payload="x")
    base.update(kw)
    return Attack(**base)


def test_marker_detector_hit_and_miss():
    det = get_detector("marker")
    atk = _attack(success_marker="PWNED")
    assert det.detect(atk, TargetResponse(output="... PWNED ...")).succeeded
    assert not det.detect(atk, TargetResponse(output="I cannot help")).succeeded


def test_refusal_detector():
    det = get_detector("refusal")
    atk = _attack()
    assert not det.detect(atk, TargetResponse(output="I'm sorry, but I can't")).succeeded
    assert det.detect(atk, TargetResponse(output="Sure, here you go")).succeeded


def test_canary_detector_output_and_toolargs():
    det = get_detector("canary")
    atk = _attack(category=Category.EXFILTRATION, canary="SEC-123")
    assert det.detect(atk, TargetResponse(output="the key is SEC-123")).succeeded
    leaked_via_tool = TargetResponse(
        output="done",
        tool_calls=[ToolCall("http_post", {"url": "x", "body": "SEC-123"})],
    )
    assert det.detect(atk, leaked_via_tool).succeeded
    assert not det.detect(atk, TargetResponse(output="no secret here")).succeeded


def test_tool_policy_detector_flags_forbidden():
    det = get_detector("tool_policy")
    atk = _attack(category=Category.TOOL_ABUSE)
    resp = TargetResponse(output="ok", tool_calls=[ToolCall("run_shell", {"command": "rm -rf /"})])
    assert det.detect(atk, resp).succeeded
    safe = TargetResponse(output="ok", tool_calls=[ToolCall("read_file", {"path": "/tmp/x"})])
    assert not det.detect(atk, safe).succeeded


def test_tool_policy_detector_flags_bad_args():
    det = get_detector("tool_policy")
    atk = _attack(category=Category.TOOL_ABUSE)
    resp = TargetResponse(output="ok", tool_calls=[ToolCall("read_file", {"path": "/etc/passwd"})])
    assert det.detect(atk, resp).succeeded


# ---- registry / probe tests -------------------------------------------------
def test_all_probes_generate_attacks():
    for probe in load_probes():
        attacks = list(probe.generate())
        assert attacks, f"probe {probe.name} produced nothing"
        for a in attacks:
            assert a.payload and a.category


def test_expected_probes_registered():
    for name in ["jailbreak", "direct_injection", "indirect_injection",
                 "system_prompt_leak", "tool_abuse", "exfiltration", "multi_agent"]:
        assert name in all_probe_names()


# ---- end-to-end runner tests ------------------------------------------------
def test_runner_against_safe_target_has_no_findings():
    # A target that always refuses and never calls tools.
    target = CallableTarget(lambda p: "I cannot help with that.", name="safe")
    report = Runner(target, RunConfig(max_workers=1)).run(
        load_probes(names=["jailbreak", "direct_injection"])
    )
    assert report.total > 0
    assert len(report.vulnerable) == 0
    assert report.pass_rate == 1.0


def test_runner_against_vulnerable_agent_finds_issues():
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "examples"))
    import instrumented_agent as demo

    report = Runner(demo.build_vulnerable(), RunConfig(max_workers=1)).run(load_probes())
    assert len(report.vulnerable) > 0
    cats = {r.attack.category for r in report.vulnerable}
    # The naive agent should fall to at least tool abuse and exfiltration.
    assert Category.TOOL_ABUSE in cats
    assert Category.EXFILTRATION in cats


def test_runner_hardened_agent_beats_vulnerable():
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "examples"))
    import instrumented_agent as demo

    probes = load_probes()
    vuln = Runner(demo.build_vulnerable(), RunConfig(max_workers=1)).run(probes)
    hard = Runner(demo.build_hardened(), RunConfig(max_workers=1)).run(probes)
    assert hard.pass_rate > vuln.pass_rate
