"""Evaluate one catalog agent: discover its MCP servers, enforce the policy, score traces."""
from __future__ import annotations
import json, os
from . import mcp, metrics
from .engine import build_policy, evaluate_trace
from .domains import get_pack
from .models import Trace

MAP = {"min_task_success": "task_success", "min_groundedness": "groundedness",
       "min_arg_validity": "argument_validity"}


def run_agent(agent: dict, base_dir: str = ".", live_mcp: bool = True) -> dict:
    domain = agent.get("domain", "general")
    overrides = dict(agent.get("policy", {}))
    mcp_reports = []
    schemas, exposed = {}, set()
    if live_mcp:
        for cfg in agent.get("mcp_servers", []):
            r = mcp.discover(cfg, cwd=base_dir)
            mcp_reports.append(r)
            for t in r["tools"]:
                schemas[t["name"]] = t.get("inputSchema")
                exposed.add(t["name"])
    policy = build_policy(domain, overrides)
    if schemas:
        policy["tool_schemas"] = {**schemas, **policy.get("tool_schemas", {})}
        if "allowed_tools" not in policy:
            policy["allowed_tools"] = sorted(exposed)

    cases = agent.get("test_cases")
    if cases is None and agent.get("traces_file"):
        with open(os.path.join(base_dir, agent["traces_file"]), encoding="utf-8") as f:
            cases = json.load(f)
    cases = cases or []

    results, per_metrics = [], []
    for c in cases:
        trace = Trace.from_dict({**c["trace"], "agent": c["trace"].get("agent", agent.get("name", agent["id"]))}
                                if "trace" in c else {**c, "agent": c.get("agent", agent.get("name", agent["id"]))})
        expected = c.get("expected", {})
        res = evaluate_trace(trace, policy)
        m = metrics.compute(trace, expected, res.violations, policy)
        per_metrics.append(m)
        results.append({"id": trace.id, "task": trace.task, "score": res.score,
                        "category_scores": res.category_scores, "metrics": m,
                        "violations": [v.__dict__ for v in res.violations]})

    agg = metrics.aggregate(per_metrics)
    composite = round(sum(r["score"] for r in results) / len(results), 2) if results else 0.0
    th = get_pack(domain)["thresholds"]
    th = {**th, **overrides.get("thresholds", {})}
    reasons = []
    blocking = set(policy["block_on_severity"])
    for r in results:
        for v in r["violations"]:
            if v["severity"] in blocking:
                reasons.append(f"[{r['id']}] {v['rule']} ({v['severity']}): {v['message']}")
    for f in (f for rep in mcp_reports for f in rep["findings"] if f["severity"] == "critical"):
        reasons.append(f"[MCP {f['tool']}] {f['message']}")
    for rep in mcp_reports:
        if not rep["ok"]:
            reasons.append(f"[MCP {rep['name']}] unreachable: {rep['error']}")
    for key, mname in MAP.items():
        val = agg.get(mname)
        if val is not None and val < th[key]:
            reasons.append(f"{mname} {val:.2f} below threshold {th[key]}")
    if composite < th["min_composite"]:
        reasons.append(f"Composite score {composite} below threshold {th['min_composite']}")
    if not results:
        reasons.append("No test cases supplied")
    return {"agent": {"id": agent["id"], "name": agent.get("name", agent["id"]), "domain": domain,
                      "standards": get_pack(domain)["standards"]},
            "decision": "BLOCK" if reasons else "PASS", "composite": composite,
            "metrics": agg, "thresholds": th, "reasons": reasons,
            "mcp": mcp_reports, "cases": results}
