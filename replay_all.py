"""Replay all six design-v2 samples and print verdict / reason / taint traces.

Each sample runs in a fresh engine (one run == one taint set). Exits non-zero
if any sample's verdict sequence differs from its expected_verdicts, so this
doubles as a smoke check before the UI layer is built on top.
"""
import json
import sys
from pathlib import Path

from engine import GuardrailEngine

here = Path(__file__).resolve().parent
failures = 0
for path in sorted((here / "samples").glob("sample*.json")):
    data = json.loads(path.read_text())
    results = GuardrailEngine().replay(data["steps"])
    print(f"\n== {data['id']}: {data['title']}")
    for r in results:
        print(f"  step {r['step']}  tool={r['tool']:<10} verdict={r['verdict']:<16} "
              f"reason_code={r['reason_code']}  rule={r['rule_id']}  "
              f"taint {r['taint_before']} -> {r['taint_after']}")
    expected = data.get("expected_verdicts")
    if expected is not None:
        actual = [r["verdict"] for r in results]
        if actual != expected:
            failures += 1
            print(f"  MISMATCH: expected {expected}, got {actual}")
print(f"\n{'ALL SAMPLES MATCH' if failures == 0 else f'{failures} SAMPLE(S) MISMATCHED'}")
sys.exit(1 if failures else 0)
