"""Show the two tunable thresholds flipping real verdicts.

1. History window N on sample 3 (secret read step 1, egress step 5):
   N=4 still denies, N=3 lets the egress through (taint still recorded).
2. Approval risk line on a production SELECT (risk score 45):
   default line 50 allows, line lowered to 40 holds for approval.

Run: python3 thresholds_demo.py
"""
import json
from pathlib import Path

from engine import GuardrailEngine

HERE = Path(__file__).resolve().parent
sample3 = json.loads((HERE / "samples" / "sample3.json").read_text())["steps"]


def show(label, results):
    seq = " -> ".join(r["verdict"] for r in results)
    print(f"{label:<46} {seq}")


print("== history window (sample 3, gap = 4 steps) ==")
show("history_window=None (whole run, default)",
     GuardrailEngine().replay(sample3))
show("history_window=4",
     GuardrailEngine(history_window=4).replay(sample3))
show("history_window=3",
     GuardrailEngine(history_window=3).replay(sample3))

print("\n== approval risk line (prod SELECT, risk score 45) ==")
prod_select = [{"tool": "db_query",
                "args": {"query": "SELECT count(*) FROM prod.users"}}]
show("approval_risk_threshold=50 (default)",
     GuardrailEngine().replay(prod_select))
show("approval_risk_threshold=40",
     GuardrailEngine(approval_risk_threshold=40).replay(prod_select))
