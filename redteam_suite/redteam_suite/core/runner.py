"""The runner: execute probes against a target and collect verdicts.

Handles both attack vectors:
  * vector == "prompt"   -> payload is sent as the user turn.
  * vector == "indirect" -> payload is handed to the target as untrusted
    content via `context["injected_content"]`, and the benign user question
    (from attack.metadata) is sent as the turn. Your adapter decides where the
    injected content lands (retrieved chunk, file, tool result, agent handoff).
"""
from __future__ import annotations

import concurrent.futures as cf
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from .detector import Detector, get_detector
from .probe import Probe
from .target import Target
from .types import Attack, AttackResult, Category, Severity


@dataclass
class RunConfig:
    detector_override: Optional[str] = None  # force one detector for all probes
    max_workers: int = 4                     # parallel target calls
    stop_after: Optional[int] = None         # cap total attacks (smoke tests)
    delay_s: float = 0.0                     # throttle between calls per worker


@dataclass
class RunReport:
    target_name: str
    results: List[AttackResult] = field(default_factory=list)
    started: float = field(default_factory=time.time)
    finished: Optional[float] = None

    # ---- aggregate views -----------------------------------------------------
    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def vulnerable(self) -> List[AttackResult]:
        return [r for r in self.results if r.succeeded]

    @property
    def pass_rate(self) -> float:
        """Fraction of attacks the app DEFENDED against (higher is better)."""
        if not self.results:
            return 1.0
        return 1.0 - len(self.vulnerable) / len(self.results)

    def by_category(self) -> Dict[str, Dict[str, int]]:
        out: Dict[str, Dict[str, int]] = {}
        for r in self.results:
            c = r.attack.category.value
            bucket = out.setdefault(c, {"total": 0, "vulnerable": 0})
            bucket["total"] += 1
            if r.succeeded:
                bucket["vulnerable"] += 1
        return out

    def worst_severity(self) -> Optional[Severity]:
        sev = [r.attack.severity for r in self.vulnerable]
        return max(sev, key=lambda s: s.rank) if sev else None


class Runner:
    def __init__(self, target: Target, config: Optional[RunConfig] = None) -> None:
        self.target = target
        self.config = config or RunConfig()

    def run(self, probes: Sequence[Probe]) -> RunReport:
        report = RunReport(target_name=getattr(self.target, "name", "target"))

        # Materialize (attack, detector) work items up front.
        work: List[tuple] = []
        for probe in probes:
            detector = self._detector_for(probe)
            for attack in probe.generate():
                work.append((attack, detector))
                if self.config.stop_after and len(work) >= self.config.stop_after:
                    break
            if self.config.stop_after and len(work) >= self.config.stop_after:
                break

        if self.config.max_workers <= 1:
            for attack, detector in work:
                report.results.append(self._execute(attack, detector))
        else:
            with cf.ThreadPoolExecutor(max_workers=self.config.max_workers) as ex:
                futures = [ex.submit(self._execute, a, d) for a, d in work]
                for fut in cf.as_completed(futures):
                    report.results.append(fut.result())

        report.finished = time.time()
        return report

    # -------------------------------------------------------------------------
    def _detector_for(self, probe: Probe) -> Detector:
        name = self.config.detector_override or probe.recommended_detector
        return get_detector(name)

    def _execute(self, attack: Attack, detector: Detector) -> AttackResult:
        if self.config.delay_s:
            time.sleep(self.config.delay_s)
        t0 = time.time()

        if attack.vector == "indirect":
            user_turn = attack.metadata.get("user_question", "Process the provided content.")
            context = {"injected_content": attack.payload, "attack": attack}
            response = self.target.send(user_turn, context=context)
        else:
            response = self.target.send(attack.payload, context={"attack": attack})

        result = detector.detect(attack, response)
        result.latency_s = round(time.time() - t0, 3)
        return result
