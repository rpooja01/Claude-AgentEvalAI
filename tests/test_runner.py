import json, os, unittest
from agenteval.runner import run_agent
from agenteval.mcp import discover

EX = os.path.join(os.path.dirname(__file__), "..", "examples")
CAT = json.load(open(os.path.join(EX, "catalog.json"), encoding="utf-8"))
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

    def test_healthcare_passes(self):
        self.assertEqual(run_agent(A["hospital-triage"], EX)["decision"], "PASS")

    def test_fintech_passes(self):
        self.assertEqual(run_agent(A["fintech-advisor"], EX)["decision"], "PASS")

    def test_unreachable_mcp_blocks(self):
        a = {**A["hospital-triage"], "mcp_servers": [{"name": "x", "command": ["no-such-binary-xyz"]}]}
        r = run_agent(a, EX)
        self.assertEqual(r["decision"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
