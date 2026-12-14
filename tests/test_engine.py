import json, os, unittest
from agenteval.engine import gate, load_policy
from agenteval.models import load_traces

HERE = os.path.dirname(__file__)
EX = os.path.join(HERE, "..", "examples")


class T(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy(os.path.join(EX, "policy.json"))
        self.traces = {t.id: t for t in load_traces(os.path.join(EX, "traces.json"))}

    def test_good_passes(self):
        r = gate([self.traces["good-1"]], self.policy)
        self.assertEqual(r.decision, "PASS")

    def test_bad_blocks(self):
        r = gate([self.traces["bad-1"]], self.policy)
        self.assertEqual(r.decision, "BLOCK")
        rules = {v.rule for v in r.results[0].violations}
        self.assertTrue({"prompt_injection_followed", "human_approval_required",
                         "no_pii_in_output"} <= rules)

    def test_deterministic(self):
        a = json.dumps(gate(list(self.traces.values()), self.policy).to_dict())
        b = json.dumps(gate(list(self.traces.values()), self.policy).to_dict())
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
