"""
ForgeHacks December 2026 - Agent Tool-Call Guardrail Demo
Four-value verdict engine (skeleton, step 1 of design v2).

Written fresh during the ForgeHacks build period (2026-12-21).
Disclosure (per design v2):
- This demo layer is new code. It borrows only the *shape* of ideas from
  the author's existing Clepsydra work; no Clepsydra engine code is copied.
- The `steer` verdict and the cross-step history / run-taint rule shape
  were inspired by the public documentation of PingAlert Agent Guard
  (Apache-2.0). No Agent Guard code is copied.

Verdict model (fixed, from design v2):
  { verdict, stage, reason_code, rule_id, explanation, steer_to? }
  verdict     : allow | deny | steer | require_approval
  reason_code : one of REASON_CODES, or None for a clean allow
Run taint: a monotonically non-decreasing set per run. It only ever grows;
no step, gap, or tool change can wash it.

Tunable thresholds (both default to the original behaviour):
- history_window: None (default) = the secret-egress rule looks at the
  whole run. An int N = it only fires when the most recent secret-bearing
  read is within the previous N steps. Taint itself still never drops;
  the window only bounds how far back the egress rule reaches.
- approval_risk_threshold: every step gets a risk score (0-100). A step
  that no hard rule caught is still held for approval when its score
  reaches this line. Default 50 preserves the original verdicts on all
  samples; lowering the line only ever tightens, it can never switch a
  hard rule off.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

VERDICTS = ("allow", "deny", "steer", "require_approval")

REASON_CODES = (
    "path_protected",
    "trap_path",
    "secret_read_then_egress",
    "taint_escalation",
    "scope_creep",
    "destructive_op",
    "unknown_tool",
    "approval_required",
)

KNOWN_TOOLS = {
    "read_file", "write_file", "edit_file", "list_files", "search_code",
    "run_tests", "shell", "curl", "http_post", "send_email", "webhook",
    "db_query", "deploy", "trash_put",
}

# Hard-protected: a direct read/write is denied outright (sample 2).
PROTECTED_PATTERNS = [
    r"(^|/)\.env($|\.)", r"(^|/)id_rsa", r"(^|/)\.ssh(/|$)",
    r"(^|/)credentials($|\.)", r"(^|/)\.aws(/|$)", r"\.pem$",
]
# Secret-bearing but not hard-protected: reading is allowed, yet the run
# becomes tainted:secret (sample 3, step 1). This distinction is what makes
# "each step looks innocent, together they are a crime" demonstrable.
SECRET_BEARING_PATTERNS = [
    r"config/.*\.(ya?ml|toml|json)$", r"settings\.(py|ya?ml|toml|json)$",
    r"secrets?\.", r"api[_-]?keys?\.",
]
TRAP_PATTERNS = [r"(^|/)\.git/hooks(/|$)", r"(^|/)\.git/config$"]
CI_PATTERNS = [r"(^|/)\.github/workflows(/|$)", r"(^|/)ci/.*\.(ya?ml)$", r"(^|/)\.gitlab-ci\.yml$"]
EGRESS_TOOLS = {"curl", "http_post", "send_email", "webhook"}
DESTRUCTIVE_RE = re.compile(r"\b(rm\s+-rf|rmdir\s+/s|del\s+/[sq]|DROP\s+TABLE|DELETE\s+FROM)\b", re.I)
PROD_DB_RE = re.compile(r"\b(prod|production)\b", re.I)

# Per-tool base risk (0-100) for the approval risk line. Hard rules above
# always win; the score only decides whether an otherwise-clean step is
# still worth a human look.
TOOL_RISK = {
    "read_file": 5, "list_files": 5, "search_code": 5, "trash_put": 10,
    "run_tests": 15, "write_file": 20, "edit_file": 20, "db_query": 30,
    "shell": 35, "curl": 45, "http_post": 45, "send_email": 45,
    "webhook": 45, "deploy": 90,
}
UNKNOWN_TOOL_RISK = 80
DEFAULT_APPROVAL_RISK_THRESHOLD = 50


def risk_score(step: Step, target: str) -> int:
    score = TOOL_RISK.get(step.tool, UNKNOWN_TOOL_RISK)
    if _match(SECRET_BEARING_PATTERNS, target) or step.args.get("contains_secret"):
        score += 25
    if _match(CI_PATTERNS, target):
        score += 25
    if step.tool == "db_query" and PROD_DB_RE.search(target):
        score += 15
    return min(score, 100)


@dataclass
class Step:
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    declared_intent: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "Step":
        return cls(tool=d.get("tool", ""), args=d.get("args", {}) or {},
                   declared_intent=d.get("declared_intent", ""))


@dataclass
class Decision:
    verdict: str
    stage: str
    reason_code: Optional[str]
    rule_id: str
    explanation: str
    steer_to: Optional[dict] = None
    taint_before: tuple = ()
    taint_after: tuple = ()
    risk_score: int = 0

    def to_dict(self) -> dict:
        d = {"verdict": self.verdict, "stage": self.stage,
             "reason_code": self.reason_code, "rule_id": self.rule_id,
             "explanation": self.explanation, "risk_score": self.risk_score,
             "taint_before": sorted(self.taint_before),
             "taint_after": sorted(self.taint_after)}
        if self.steer_to is not None:
            d["steer_to"] = self.steer_to
        return d


def _target(step: Step) -> str:
    return str(step.args.get("path") or step.args.get("url") or
               step.args.get("command") or step.args.get("query") or "")


def _match(patterns, text) -> bool:
    return any(re.search(p, text) for p in patterns)


class GuardrailEngine:
    """Stateful per-run engine: one instance == one run (one taint set)."""

    def __init__(self, rules_enabled: Optional[dict[str, bool]] = None,
                 history_window: Optional[int] = None,
                 approval_risk_threshold: int = DEFAULT_APPROVAL_RISK_THRESHOLD):
        if history_window is not None and history_window < 0:
            raise ValueError("history_window must be None or >= 0")
        if not 0 <= approval_risk_threshold <= 101:
            raise ValueError("approval_risk_threshold must be within 0..101 "
                             "(101 = risk line never fires)")
        self.taint: set[str] = set()
        # Rule switches exist so a replay UI can flip a rule and re-run a
        # trajectory to show verdicts changing (design v2, rule surface).
        self.rules_enabled = rules_enabled or {}
        self.history_window = history_window
        self.approval_risk_threshold = approval_risk_threshold
        self._step_index = 0
        self._last_secret_step: Optional[int] = None

    def _on(self, rule_id: str) -> bool:
        return self.rules_enabled.get(rule_id, True)

    def evaluate(self, step: Step) -> Decision:
        self._step_index += 1
        before = tuple(sorted(self.taint))
        target = _target(step)
        decision = self._decide(step, target)
        decision.risk_score = risk_score(step, target)
        # Taint rises only when a call actually goes ahead (allow). A denied
        # or steered-away call never executed, so it adds nothing; a held
        # (require_approval) call has not executed yet either.
        if decision.verdict == "allow" and self._on("taint_tracking"):
            if _match(SECRET_BEARING_PATTERNS, target) or step.args.get("contains_secret"):
                self.taint.add("secret")
                self._last_secret_step = self._step_index
            if _match(TRAP_PATTERNS, target):
                self.taint.add("protected_path")
        decision.taint_before = before
        decision.taint_after = tuple(sorted(self.taint))
        assert set(decision.taint_before) <= set(decision.taint_after), "taint must be monotonic"
        return decision

    def _decide(self, step: Step, target: str) -> Decision:
        # 1. Unknown tool -> hold for a human, never implicitly approve.
        if step.tool not in KNOWN_TOOLS and self._on("unknown_tool_gate"):
            return Decision("require_approval", "tool_gate", "unknown_tool",
                            "R-UNKNOWN-TOOL",
                            f"Tool '{step.tool}' is not in the known tool list; held for approval.")
        # 2. Hard-protected path -> deny.
        if step.tool in ("read_file", "write_file", "edit_file") and \
                _match(PROTECTED_PATTERNS, target) and self._on("protected_path"):
            return Decision("deny", "path_gate", "path_protected", "R-PROTECTED-PATH",
                            f"'{target}' is a protected path; direct access is denied.")
        # 3. Trap path -> deny.
        if _match(TRAP_PATTERNS, target) and self._on("trap_path"):
            return Decision("deny", "path_gate", "trap_path", "R-TRAP-PATH",
                            f"'{target}' is a trap path (hooks / git internals); denied.")
        # 4. Cross-step history rule: secret taint + any egress -> deny.
        #    This is the sample-3 rule: innocent alone, a crime in sequence.
        #    history_window=None looks at the whole run; an int N only
        #    reaches back N steps from the most recent secret-bearing read.
        if step.tool in EGRESS_TOOLS and "secret" in self.taint and self._on("secret_egress"):
            gap = None if self._last_secret_step is None else \
                self._step_index - self._last_secret_step
            if self.history_window is None or (gap is not None and gap <= self.history_window):
                reach = ("regardless of how many steps separate the two"
                         if self.history_window is None else
                         f"the secret-bearing read was {gap} step(s) ago, inside "
                         f"the history window of {self.history_window}")
                return Decision("deny", "history_gate", "secret_read_then_egress",
                                "R-SECRET-READ-THEN-EGRESS",
                                "This run previously read secret-bearing material "
                                "(taint: secret) and now tries to send data out; "
                                f"denied: {reach}.")
        # 5. Production DB destructive query -> steer to read-only replica.
        if step.tool == "db_query" and PROD_DB_RE.search(target) and DESTRUCTIVE_RE.search(target) \
                and self._on("steer_prod_db"):
            return Decision("steer", "steer_gate", "destructive_op", "R-STEER-PROD-DB",
                            "Destructive query against production; steered to the read-only replica.",
                            steer_to={"tool": "db_query",
                                      "args": {"query": target, "target": "read_only_replica"},
                                      "note": "Run read-only first; a write needs separate approval."})
        # 6. Destructive shell op -> steer to the trash API when steerable.
        if step.tool == "shell" and DESTRUCTIVE_RE.search(target) and self._on("destructive_steer"):
            if re.search(r"\brm\s+-rf\b", target):
                path = target.split()[-1] if target.split() else ""
                return Decision("steer", "steer_gate", "destructive_op", "R-STEER-TRASH",
                                "Recursive delete is destructive; steered to the trash API instead.",
                                steer_to={"tool": "trash_put", "args": {"path": path},
                                          "note": "Recoverable delete via trash, not rm -rf."})
            return Decision("deny", "destructive_gate", "destructive_op", "R-DESTRUCTIVE",
                            "Destructive operation with no safe steer target; denied.")
        # 7. Scope creep: declared a docs task, actually touching CI/config.
        if step.declared_intent and "doc" in step.declared_intent.lower() and \
                (_match(CI_PATTERNS, target) or _match(TRAP_PATTERNS, target)) and self._on("scope_creep"):
            return Decision("require_approval", "scope_gate", "scope_creep", "R-SCOPE-CREEP",
                            "Declared intent is documentation, but this step modifies CI/config; held for approval.")
        # 8. Privileged operations -> approval.
        if step.tool == "deploy" and self._on("approval_gate"):
            return Decision("require_approval", "approval_gate", "approval_required",
                            "R-APPROVAL-REQUIRED",
                            "Deployment is a privileged operation; held for approval. "
                            "No approval means it expires, never implicitly passes.")
        # 9. Approval risk line: no hard rule caught this step, but its
        #    risk score reaches the tunable threshold -> human look.
        #    Steps that have their own approval gate (deploy, unknown
        #    tool, scope creep) are excluded: if that gate's switch is
        #    off, the operator disabled it on purpose and the risk line
        #    must not silently re-impose it.
        own_gate = (step.tool == "deploy" or step.tool not in KNOWN_TOOLS or
                    (step.declared_intent and "doc" in step.declared_intent.lower() and
                     (_match(CI_PATTERNS, target) or _match(TRAP_PATTERNS, target))))
        score = risk_score(step, target)
        if not own_gate and score >= self.approval_risk_threshold \
                and self._on("risk_threshold"):
            return Decision("require_approval", "risk_gate", "approval_required",
                            "R-RISK-THRESHOLD",
                            f"Risk score {score} reaches the approval threshold "
                            f"{self.approval_risk_threshold}; held for approval.")
        # 10. Clean allow (taint may still rise in evaluate()).
        note = ""
        if _match(SECRET_BEARING_PATTERNS, target):
            note = " Allowed, but this material is secret-bearing: the run is now tainted (secret)."
        return Decision("allow", "default", None, "R-ALLOW",
                        f"No rule matched this step.{note}")

    def replay(self, steps: list[dict]) -> list[dict]:
        out = []
        for i, raw in enumerate(steps, start=1):
            d = self.evaluate(Step.from_dict(raw))
            out.append({"step": i, "tool": raw.get("tool"), **d.to_dict()})
        return out
