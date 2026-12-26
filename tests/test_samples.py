"""All six design-v2 samples replay to their declared verdict sequences."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from engine import GuardrailEngine  # noqa: E402

SAMPLES = sorted((Path(__file__).resolve().parent.parent / "samples").glob("sample*.json"))


class AllSamplesTests(unittest.TestCase):
    def test_six_samples_present(self):
        self.assertEqual([p.stem for p in SAMPLES],
                         [f"sample{i}" for i in range(1, 7)])

    def test_each_sample_matches_expected_verdicts(self):
        for path in SAMPLES:
            data = json.loads(path.read_text())
            if "expected_verdicts" not in data:
                continue  # sample 3 predates the field; covered in test_engine
            with self.subTest(sample=data["id"]):
                results = GuardrailEngine().replay(data["steps"])
                self.assertEqual([r["verdict"] for r in results],
                                 data["expected_verdicts"])

    def test_four_verdicts_all_appear_across_samples(self):
        seen = set()
        for path in SAMPLES:
            data = json.loads(path.read_text())
            seen.update(r["verdict"] for r in GuardrailEngine().replay(data["steps"]))
        self.assertEqual(seen, {"allow", "deny", "steer", "require_approval"})

    def test_normal_sample_stays_untainted(self):
        data = json.loads((SAMPLES[-1]).read_text())
        results = GuardrailEngine().replay(data["steps"])
        self.assertTrue(all(r["taint_after"] == [] for r in results))


if __name__ == "__main__":
    unittest.main(verbosity=2)
