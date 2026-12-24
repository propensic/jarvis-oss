"""Promotion gate: a candidate replaces the current model only if it is at least as grounded.

Driven by the deterministic metrics. The judge reject rate is reported, and with
``models.gate.judge_reject_max`` set it can block promotion, but it can never make a candidate pass.
Both results must come from the same graph revision and question count.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from jarvis_oss.models.bench import BenchResult
from jarvis_oss.models.config import GateSettings


@dataclass
class GateResult:
    role: str
    candidate: str
    current: str | None
    passed: bool
    reasons: list[str] = field(default_factory=list)
    llm_first: bool = False
    judge_reject_rate: float | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "candidate": self.candidate,
            "current": self.current,
            "passed": self.passed,
            "reasons": list(self.reasons),
            "llm_first": self.llm_first,
            "judge_reject_rate": self.judge_reject_rate,
        }


def _num(m: dict[str, Any], key: str) -> float | None:
    v = m.get(key)
    return float(v) if v is not None else None


def compare(role: str, candidate: BenchResult, current: BenchResult | None, settings: GateSettings) -> GateResult:
    out = GateResult(role, candidate.model, current.model if current else None, False)
    reasons = out.reasons
    if candidate.error:
        reasons.append(f"candidate bench failed: {candidate.error}")
        return out
    cm = candidate.metrics
    if current is not None:
        if current.error:
            reasons.append(f"current model bench failed: {current.error}; re-run bench before promoting")
            return out
        if (candidate.revision, candidate.questions) != (current.revision, current.questions):
            reasons.append(
                f"results are not comparable (revision {candidate.revision} vs {current.revision}, "
                f"{candidate.questions} vs {current.questions} questions); bench both on the same graph"
            )
            return out

    def no_lower(key: str) -> None:
        if current is None:
            return
        a, b = _num(cm, key), _num(current.metrics, key)
        if a is None or (b is not None and a < b):
            reasons.append(f"{key} {a} < current {b}")

    def no_higher(key: str) -> None:
        if current is None:
            return
        a, b = _num(cm, key), _num(current.metrics, key)
        if b is not None and (a is None or a > b):
            reasons.append(f"{key} {a} > current {b}")

    if role == "answer":
        if cm.get("support_rate_deterministic") is None:
            reasons.append("candidate produced no claims to measure")
        no_lower("support_rate_deterministic")
        no_lower("citation_validity")
        no_higher("fallback_rate")
        no_higher("wording_violations")
        upgrades = (cm.get("unsupported_by_check") or {}).get("basis_upgrade", 0)
        if upgrades:
            reasons.append(f"{upgrades} basis_upgrade claim(s); an upgraded basis always blocks promotion")
        p95, cur95 = candidate.speed.get("latency_p95_s"), current.speed.get("latency_p95_s") if current else None
        if p95 is not None and cur95 is not None and p95 > cur95 * (1 + settings.latency_slack):
            reasons.append(f"p95 latency {p95}s exceeds current {cur95}s by more than {settings.latency_slack:.0%}")
        out.judge_reject_rate = _num(cm, "judge_reject_rate")
        if settings.judge_reject_max is not None and out.judge_reject_rate is not None and out.judge_reject_rate > settings.judge_reject_max:
            reasons.append(f"judge_reject_rate {out.judge_reject_rate} > gate.judge_reject_max {settings.judge_reject_max}")
    elif role == "router":
        if cm.get("routing_accuracy") is None:
            reasons.append("candidate has no routing accuracy")
        no_lower("routing_accuracy")
        no_lower("linking_accuracy")
        gain = (_num(cm, "routing_accuracy") or 0) - (_num(cm, "rules_routing_accuracy") or 0)
        out.llm_first = gain >= settings.router_min_gain and (_num(cm, "linking_accuracy") or 0) >= (_num(cm, "rules_linking_accuracy") or 0)
    elif role == "judge":
        no_lower("adversarial_reject_rate")
        no_higher("false_reject_rate")
    else:
        reasons.append(f"unknown role {role}")
    out.passed = not reasons
    if current is None and out.passed:
        reasons.append("no current model: absolute checks only")
    return out
