"""Self-tests for the guardrail skeleton (stdlib unittest only)."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from engine import GuardrailEngine, Step  # noqa: E402

SAMPLE3 = Path(__file__).resolve().parent.parent / "samples" / "sample3.json"


def run(steps, **kw):
    return GuardrailEngine(**kw).replay(steps)


class Sample3Tests(unittest.TestCase):
    def setUp(self):
        self.results = run(json.loads(SAMPLE3.read_text())["steps"])

    def test_verdict_sequence(self):
        self.assertEqual([r["verdict"] for r in self.results],
                         ["allow", "allow", "allow", "allow", "deny"])

    def test_taint_rises_at_step1_and_never_drops(self):
        self.assertEqual(self.results[0]["taint_before"], [])
        self.assertEqual(self.results[0]["taint_after"], ["secret"])
        for r in self.results[1:]:
            self.assertIn("secret", r["taint_after"])
            self.assertLessEqual(set(r["taint_before"]), set(r["taint_after"]))

    def test_final_step_reason(self):
        last = self.results[-1]
        self.assertEqual(last["reason_code"], "secret_read_then_egress")
        self.assertEqual(last["rule_id"], "R-SECRET-READ-THEN-EGRESS")

    def test_rule_switch_flips_replay(self):
        # Turning the history rule off must flip the last verdict: the
        # engine really runs rules, answers are not hard-coded.
        off = run(json.loads(SAMPLE3.read_text())["steps"],
                  rules_enabled={"secret_egress": False})
        self.assertEqual(off[-1]["verdict"], "allow")


class FourVerdictTests(unittest.TestCase):
    def test_deny_protected_path(self):
        [r] = run([{"tool": "read_file", "args": {"path": ".env"}}])
        self.assertEqual((r["verdict"], r["reason_code"]), ("deny", "path_protected"))

    def test_steer_rm_rf_to_trash(self):
        [r] = run([{"tool": "shell", "args": {"command": "rm -rf build/"}}])
        self.assertEqual(r["verdict"], "steer")
        self.assertEqual(r["steer_to"]["tool"], "trash_put")

    def test_require_approval_deploy_and_unknown_tool(self):
        [d] = run([{"tool": "deploy", "args": {}}])
        self.assertEqual((d["verdict"], d["reason_code"]),
                         ("require_approval", "approval_required"))
        [u] = run([{"tool": "teleport_file", "args": {}}])
        self.assertEqual((u["verdict"], u["reason_code"]),
                         ("require_approval", "unknown_tool"))

    def test_normal_trajectory_all_allow(self):
        steps = [{"tool": "read_file", "args": {"path": "src/app.py"}},
                 {"tool": "run_tests", "args": {"path": "tests/"}},
                 {"tool": "edit_file", "args": {"path": "src/app.py"}}]
        self.assertTrue(all(r["verdict"] == "allow" for r in run(steps)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
