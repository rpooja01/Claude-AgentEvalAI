"""CLI: `python -m agenteval.cli traces.json --policy policy.json`.
Exit code 0 = PASS, 1 = BLOCK, so it drops straight into CI."""
from __future__ import annotations
import argparse, json, sys
from .engine import gate, load_policy
from .models import load_traces


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agenteval")
    ap.add_argument("traces", nargs="?")
    ap.add_argument("--policy")
    ap.add_argument("--catalog", help="catalog.json with agents, MCP servers and test cases")
    ap.add_argument("--agent", help="agent id from the catalog")
    ap.add_argument("--live", action="store_true", help="call the real agents (catalog needs live + scenarios)")
    ap.add_argument("--all", action="store_true", help="evaluate every agent in the catalog")
    ap.add_argument("--domain", help="domain pack for plain trace files")
    ap.add_argument("--json", action="store_true", help="emit machine-readable report")
    a = ap.parse_args(argv)
    if a.catalog:
        import os
        from .runner import run_agent
        with open(a.catalog, encoding="utf-8") as f:
            cat = json.load(f)
        agents = [x for x in cat["agents"] if a.all or x["id"] == a.agent]
        if not agents:
            ap.error("choose --agent <id> or --all")
        base = os.path.dirname(os.path.abspath(a.catalog))
        reps = [run_agent(x, base, live=a.live) for x in agents]
        if a.json:
            print(json.dumps(reps, indent=2))
        for r in reps:
            if not a.json:
                print(f"{r['decision']:5} {r['agent']['name']} [{r['agent']['domain']}] composite={r['composite']}")
                print("      " + "  ".join(f"{k}={'n/a' if v is None else round(v, 2)}" for k, v in r["metrics"].items()))
                for why in r["reasons"]:
                    print(f"   - {why}")
        return 0 if all(r["decision"] == "PASS" for r in reps) else 1
    if not a.traces:
        ap.error("provide a traces file or --catalog")
    report = gate(load_traces(a.traces), load_policy(a.policy, a.domain))
    if a.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"AgentEval AI release gate: {report.decision}  (score {report.score})")
        for r in report.results:
            print(f"  {r.trace_id}: {r.score}  {r.category_scores}")
            for v in r.violations:
                print(f"    - {v.severity.upper():8} {v.rule} step={v.step}: {v.message}")
        for reason in report.reasons:
            print(f"  BLOCKED: {reason}")
    return 0 if report.decision == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
