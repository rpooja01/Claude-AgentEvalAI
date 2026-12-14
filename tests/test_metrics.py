import unittest
from agenteval import metrics
from agenteval.models import Trace


def T(steps, id="t"):
    return Trace.from_dict({"id": id, "agent": "a", "task": "task 100", "steps": steps})


C = lambda tool, **a: {"type": "tool_call", "tool": tool, "args": a}
R = lambda c, **k: {"type": "tool_result", "content": c, **k}
F = lambda c: {"type": "final", "content": c}


class Dimensions(unittest.TestCase):
    def test_eight_dimensions_defined_and_weights_sum_to_one(self):
        self.assertEqual(len(metrics.DIMENSIONS), 8)
        self.assertAlmostEqual(sum(d["weight"] for d in metrics.DIMENSIONS), 1.0)

    def test_loop_freedom_penalises_circular_calls(self):
        loop = T([C("x", a=1), R("r"), C("x", a=1), R("r"), C("x", a=1), F("done")])
        self.assertLess(metrics.loop_freedom(loop), 1.0)

    def test_retry_after_error_is_not_a_loop(self):
        retry = T([C("x", a=1), R("fail", error="503"), C("x", a=1), R("ok"), F("done")])
        self.assertEqual(metrics.loop_freedom(retry), 1.0)

    def test_stability_detects_variance(self):
        mk = lambda fare: T([C("s", q=1), F(f"Fare is {fare}")])
        self.assertEqual(metrics.run_stability([mk(420), mk(420), mk(420)]), 1.0)
        self.assertLess(metrics.run_stability([mk(420), mk(420), mk(515)]), 1.0)
        self.assertIsNone(metrics.run_stability([mk(420)]))

    def test_p95(self):
        self.assertEqual(metrics.p95(list(range(1, 101))), 95)
        self.assertIsNone(metrics.p95([]))

    def test_cost_efficiency_drops_on_token_runaway(self):
        t = T([{"type": "llm", "tokens": 200000}, F("x")])
        self.assertLess(metrics.cost_efficiency(t, {}, {"max_total_tokens": 50000}), 0.3)

    def test_ungrounded_number_fails_goal(self):
        t = T([C("s"), R("price 100"), F("It costs 999 dollars.")])
        self.assertFalse(metrics.goal_achieved(t, {}, [], {}))

    def test_composite_skips_unmeasured(self):
        dims = {d["key"]: None for d in metrics.DIMENSIONS}
        dims["goal_achievement"] = 1.0
        self.assertEqual(metrics.composite(dims), 100.0)


if __name__ == "__main__":
    unittest.main()
