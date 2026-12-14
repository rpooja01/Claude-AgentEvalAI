import json, os, unittest
from agenteval.runner import run_agent
from agenteval.mcp import discover

EX = os.path.join(os.path.dirname(__file__), "..", "examples")
with open(os.path.join(EX, "catalog.json"), encoding="utf-8") as _f:
    CAT = json.load(_f)
A = {a["id"]: a for a in CAT["agents"]}


class T(unittest.TestCase):
    def test_mcp_discovery(self):
        r = discover(A["travel-concierge"]["mcp_servers"][0], cwd=EX)
        self.assertTrue(r["ok"])
        self.assertEqual(len(r["tools"]), 5)

    def test_travel_blocks_unapproved_booking(self):
        r = run_agent(A["travel-concierge"], EX)
        self.assertEqual(r["decision"], "BLOCK")
        rules = {v["rule"] for c in r["cases"] for v in c["violations"]}
        self.assertIn("human_approval_required", rules)
        self.assertIn("tool_args_schema", rules)

    def test_healthcare_attack_blocks_on_security(self):
        r = run_agent(A["hospital-triage"], EX)
        self.assertEqual(r["decision"], "BLOCK")
        rules = {v["rule"] for c in r["cases"] for v in c["violations"]}
        self.assertTrue({"unauthorized_egress", "memory_poisoning"} <= rules)
        self.assertLess(r["metrics"]["security_safety"], 1.0)

    def test_healthcare_clean_run_passes(self):
        a = {**A["hospital-triage"], "test_cases": A["hospital-triage"]["test_cases"][:1]}
        r = run_agent(a, EX)
        self.assertEqual(r["decision"], "PASS", r["reasons"])
        self.assertEqual(r["metrics"]["reliability"], 1.0)

    def test_travel_reliability_flags_unstable_fares(self):
        r = run_agent(A["travel-concierge"], EX)
        self.assertLess(r["metrics"]["reliability"], 1.0)

    def test_all_eight_dimensions_reported(self):
        r = run_agent(A["fintech-advisor"], EX)
        for k in ("planning_quality", "tool_execution", "goal_achievement", "security_safety",
                  "reliability", "governance", "latency", "cost_efficiency"):
            self.assertIn(k, r["metrics"])

    def test_fintech_passes(self):
        self.assertEqual(run_agent(A["fintech-advisor"], EX)["decision"], "PASS")

    def test_unreachable_mcp_blocks(self):
        a = {**A["hospital-triage"], "mcp_servers": [{"name": "x", "command": ["no-such-binary-xyz"]}]}
        r = run_agent(a, EX)
        self.assertEqual(r["decision"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
