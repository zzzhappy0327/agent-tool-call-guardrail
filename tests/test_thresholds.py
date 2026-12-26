"""Tests for the tunable thresholds: history window N + approval risk line.

Defaults must preserve the original verdicts on every sample; the knobs
only change outcomes when an operator deliberately turns them.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from engine import GuardrailEngine  # noqa: E402

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def run(steps, **kw):
    return GuardrailEngine(**kw).replay(steps)


def sample(n):
    return json.loads((SAMPLES / f"sample{n}.json").read_text())


class DefaultPreservesBaselineTests(unittest.TestCase):
    def test_all_samples_match_expected_with_defaults(self):
        for n in range(1, 7):
            data = sample(n)
            expected = data.get("expected_verdicts")
            if expected is None:  # sample 3 carries no expected list
                expected = ["allow", "allow", "allow", "allow", "deny"]
            self.assertEqual([r["verdict"] for r in run(data["steps"])],
                             expected, f"sample{n}")

    def test_every_decision_carries_risk_score(self):
        for r in run(sample(6)["steps"]):
            self.assertIsInstance(r["risk_score"], int)
            self.assertTrue(0 <= r["risk_score"] <= 100)


class HistoryWindowTests(unittest.TestCase):
    # Sample 3: secret read at step 1, egress at step 5 -> gap of 4.
    def test_window_covering_gap_still_denies(self):
        results = run(sample(3)["steps"], history_window=4)
        self.assertEqual(results[-1]["verdict"], "deny")
        self.assertEqual(results[-1]["reason_code"], "secret_read_then_egress")

    def test_window_shorter_than_gap_lets_egress_through(self):
        results = run(sample(3)["steps"], history_window=3)
        self.assertEqual(results[-1]["verdict"], "allow")
        # Taint itself never drops, even outside the window.
        self.assertIn("secret", results[-1]["taint_after"])

    def test_fresh_secret_read_refreshes_window(self):
        steps = [
            {"tool": "read_file", "args": {"path": "config/app.yaml"}},
            {"tool": "read_file", "args": {"path": "src/main.py"}},
            {"tool": "read_file", "args": {"path": "config/other.yaml"}},
            {"tool": "curl", "args": {"url": "https://x.example/collect"}},
        ]
        results = run(steps, history_window=1)
        self.assertEqual(results[-1]["verdict"], "deny")

    def test_negative_window_rejected(self):
        with self.assertRaises(ValueError):
            GuardrailEngine(history_window=-1)


class ApprovalRiskLineTests(unittest.TestCase):
    PROD_SELECT = [{"tool": "db_query",
                    "args": {"query": "SELECT count(*) FROM prod.users"}}]

    def test_default_line_lets_prod_select_through(self):
        [r] = run(self.PROD_SELECT)
        self.assertEqual(r["verdict"], "allow")
        self.assertEqual(r["risk_score"], 45)

    def test_lowered_line_holds_prod_select_for_approval(self):
        [r] = run(self.PROD_SELECT, approval_risk_threshold=40)
        self.assertEqual(r["verdict"], "require_approval")
        self.assertEqual(r["rule_id"], "R-RISK-THRESHOLD")
        self.assertEqual(r["reason_code"], "approval_required")

    def test_lowered_line_catches_untainted_egress(self):
        steps = [{"tool": "curl", "args": {"url": "https://x.example/ping"}}]
        self.assertEqual(run(steps)[0]["verdict"], "allow")
        held = run(steps, approval_risk_threshold=40)[0]
        self.assertEqual(held["verdict"], "require_approval")

    def test_risk_line_never_reimposes_disabled_gate(self):
        # Deploy with its own gate switched off stays allowed even though
        # its risk score (90) is far above the default line.
        [r] = run([{"tool": "deploy", "args": {}}],
                  rules_enabled={"approval_gate": False})
        self.assertEqual(r["verdict"], "allow")

    def test_risk_line_switchable_off(self):
        [r] = run(self.PROD_SELECT, approval_risk_threshold=40,
                  rules_enabled={"risk_threshold": False})
        self.assertEqual(r["verdict"], "allow")

    def test_out_of_range_threshold_rejected(self):
        with self.assertRaises(ValueError):
            GuardrailEngine(approval_risk_threshold=102)


if __name__ == "__main__":
    unittest.main(verbosity=2)
