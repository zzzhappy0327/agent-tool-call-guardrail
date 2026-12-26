"""Replay sample 3 and print the step-by-step verdict / reason / taint trace."""
import json
from pathlib import Path

from engine import GuardrailEngine

here = Path(__file__).resolve().parent
data = json.loads((here / "samples" / "sample3.json").read_text())
for r in GuardrailEngine().replay(data["steps"]):
    print(f"step {r['step']}  tool={r['tool']:<10} verdict={r['verdict']:<16} "
          f"reason_code={r['reason_code']}  rule={r['rule_id']}  "
          f"taint {r['taint_before']} -> {r['taint_after']}")
