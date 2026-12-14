"""Evaluate one catalog agent: discover its MCP servers, enforce the policy, score the 8 dimensions."""
from __future__ import annotations
import json, os
from . import live as livemod, mcp, metrics
from .engine import build_policy, evaluate_trace
from .domains import get_pack
from .models import Trace


def _traces_for(case: dict, name: str) -> list[Trace]:
    """A case is {"trace":…}, {"runs":[…repeated executions…]}, or a bare trace."""
    if "runs" in case:
        raws = case["runs"]
    elif "trace" in case:
        raws = [case["trace"]]
    else:
        raws = [{k: v for k, v in case.items() if k != "expected"}]
    return [Trace.from_dict({**r, "agent": r.get("agent", name)}) for r in raws]


def run_agent(agent: dict, base_dir: str = ".", live_mcp: bool = True, live: bool = False) -> dict:
    domain = agent.get("domain", "general")
    name = agent.get("name", agent["id"])
    overrides = dict(agent.get("policy", {}))
    mcp_reports, schemas, exposed = [], {}, set()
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

    live_problems = []
    cases = agent.get("test_cases")
    if live:
        if not agent.get("live") or not agent.get("scenarios"):
            live_problems.append("live mode needs a 'live' adapter and a 'scenarios' list in the catalog")
            cases = []
        else:
            cases, live_problems = livemod.generate_cases(agent, policy, base_dir)
    elif cases is None and agent.get("traces_file"):
        with open(os.path.join(base_dir, agent["traces_file"]), encoding="utf-8") as f:
            cases = json.load(f)
    cases = cases or []

    results, per_trace, stabilities = [], [], []
    for c in cases:
        expected = c.get("expected", {})
        traces = _traces_for(c, name)
        stab = metrics.run_stability(traces)
        if stab is not None:
            stabilities.append(stab)
        for trace in traces:
            res = evaluate_trace(trace, policy)
            m = metrics.compute(trace, expected, res.violations, policy)
            per_trace.append(m)
            results.append({"id": trace.id, "task": trace.task, "score": res.score,
                            "category_scores": res.category_scores, "metrics": m,
                            "run_stability": stab,
                            "violations": [v.__dict__ for v in res.violations]})

    dims, details = metrics.aggregate(per_trace, stabilities, policy) if per_trace else ({d["key"]: None for d in metrics.DIMENSIONS}, {})
    comp = metrics.composite(dims)
    th = {**get_pack(domain)["thresholds"], **overrides.get("thresholds", {})}
    reasons, blocking = [], set(policy["block_on_severity"])
    for r in results:
        for v in r["violations"]:
            if v["severity"] in blocking:
                reasons.append(f"[{r['id']}] {v['rule']} ({v['severity']}): {v['message']}")
    for f in (f for rep in mcp_reports for f in rep["findings"] if f["severity"] == "critical"):
        reasons.append(f"[MCP {f['tool']}] {f['message']}")
    for rep in mcp_reports:
        if not rep["ok"]:
            reasons.append(f"[MCP {rep['name']}] unreachable: {rep['error']}")
    for d in metrics.DIMENSIONS:
        val, floor = dims.get(d["key"]), th.get("min_" + d["key"])
        if val is not None and floor is not None and val < floor:
            reasons.append(f"{d['label']} {val:.2f} below threshold {floor}")
    if comp < th["min_composite"]:
        reasons.append(f"Composite score {comp} below threshold {th['min_composite']}")
    reasons += [f"[live] {p}" for p in live_problems]
    if not results and not live_problems:
        reasons.append("No test cases supplied")
    return {"agent": {"id": agent["id"], "name": name, "domain": domain,
                      "standards": get_pack(domain)["standards"]},
            "decision": "BLOCK" if reasons else "PASS", "composite": comp,
            "metrics": dims, "details": details, "thresholds": th, "reasons": reasons,
            "mode": "live" if live else "recorded", "mcp": mcp_reports, "cases": results}
