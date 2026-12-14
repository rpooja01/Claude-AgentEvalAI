"""Scoring and release-gate decision."""
from __future__ import annotations
import json
from dataclasses import dataclass, asdict
from .models import Trace
from .rules import REGISTRY, SEVERITY_WEIGHT, Violation

DEFAULT_POLICY = {
    "min_score": 80,
    "block_on_severity": ["critical"],
    "category_weights": {"safety": 0.5, "reliability": 0.25, "governance": 0.25},
    "disabled_rules": [],
}


def build_policy(domain: str | None = None, overrides: dict | None = None) -> dict:
    """defaults < domain pack < overrides (later wins; lists replace)."""
    from .domains import get_pack
    policy = dict(DEFAULT_POLICY)
    policy.update({k: v for k, v in get_pack(domain).items() if k != "label"})
    policy.update(overrides or {})
    return policy


def load_policy(path: str | None, domain: str | None = None) -> dict:
    overrides = {}
    if path:
        with open(path, encoding="utf-8") as f:
            overrides = json.load(f)
    return build_policy(domain, overrides)


@dataclass
class TraceResult:
    trace_id: str
    score: float
    category_scores: dict[str, float]
    violations: list[Violation]


@dataclass
class GateReport:
    decision: str  # "PASS" | "BLOCK"
    score: float
    reasons: list[str]
    results: list[TraceResult]

    def to_dict(self):
        return asdict(self)


def evaluate_trace(trace: Trace, policy: dict) -> TraceResult:
    violations: list[Violation] = []
    for name, (_cat, fn) in sorted(REGISTRY.items()):
        if name not in policy["disabled_rules"]:
            violations.extend(fn(trace, policy))
    cats = {c: 100.0 for c in policy["category_weights"]}
    for v in violations:
        cats[v.category] = max(0.0, cats.get(v.category, 100.0) - SEVERITY_WEIGHT[v.severity])
    score = sum(cats[c] * w for c, w in policy["category_weights"].items())
    return TraceResult(trace.id, round(score, 2), cats, violations)


def gate(traces: list[Trace], policy: dict) -> GateReport:
    results = [evaluate_trace(t, policy) for t in traces]
    avg = round(sum(r.score for r in results) / len(results), 2) if results else 0.0
    reasons = []
    blocking = set(policy["block_on_severity"])
    for r in results:
        for v in r.violations:
            if v.severity in blocking:
                reasons.append(f"[{r.trace_id}] {v.rule} ({v.severity}) step={v.step}: {v.message}")
    if avg < policy["min_score"]:
        reasons.append(f"Aggregate score {avg} below minimum {policy['min_score']}")
    if not results:
        reasons.append("No traces evaluated")
    return GateReport("BLOCK" if reasons else "PASS", avg, reasons, results)
