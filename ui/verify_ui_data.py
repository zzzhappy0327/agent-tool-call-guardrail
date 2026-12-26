"""Independently verify ui/data.json against a fresh engine.

For every sample this checks, using brand-new GuardrailEngine runs:
  1. the baseline variant equals the engine's replay of the raw steps
     (full step dicts, not just verdicts);
  2. for ALL 2^9 global rule-switch combinations, the variant the page
     would look up (combination restricted to the sample's relevant
     rules) equals the engine's replay under that full combination;
  3. the baseline verdict sequence equals the sample's expected_verdicts
     where the sample declares them (same check replay_all.py makes).

Exits non-zero on any mismatch.
"""
import itertools
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEMO = HERE.parent
sys.path.insert(0, str(DEMO))

from engine import GuardrailEngine  # noqa: E402

ALL_RULES = [r["switch"] for r in json.loads((HERE / "data.json").read_text())["rules"]]


def replay(steps, disabled):
    enabled = {r: (r not in disabled) for r in ALL_RULES}
    return GuardrailEngine(rules_enabled=enabled).replay(steps)


def main():
    payload = json.loads((HERE / "data.json").read_text())
    failures = 0
    for sample in payload["samples"]:
        raw = json.loads((DEMO / "samples" / f"{sample['id'].replace('-', '')}.json").read_text())
        steps = raw["steps"]
        assert steps == sample["steps"], f"{sample['id']}: stored steps differ from sample file"
        relevant = set(sample["relevant_rules"])

        baseline = replay(steps, set())
        if sample["variants"][""] != baseline:
            failures += 1
            print(f"{sample['id']}: baseline variant != fresh engine replay")

        expected = raw.get("expected_verdicts")
        if expected is not None:
            actual = [r["verdict"] for r in baseline]
            if actual != expected:
                failures += 1
                print(f"{sample['id']}: verdicts {actual} != expected {expected}")

        checked = 0
        for n in range(len(ALL_RULES) + 1):
            for combo in itertools.combinations(ALL_RULES, n):
                disabled = set(combo)
                key = ",".join(sorted(disabled & relevant))
                looked_up = sample["variants"][key]
                truth = replay(steps, disabled)
                if looked_up != truth:
                    failures += 1
                    print(f"{sample['id']}: combo disabled={sorted(disabled)} "
                          f"lookup key '{key}' != engine replay")
                checked += 1
        print(f"{sample['id']}: baseline ok, {checked} switch combinations verified")
    print("UI DATA MATCHES ENGINE" if failures == 0 else f"{failures} MISMATCH(ES)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
