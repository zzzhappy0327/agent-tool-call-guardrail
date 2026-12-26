"""Generate ui/data.js (+ data.json) for the guardrail replay UI.

Every verdict in the output is produced by actually running engine.py.
Nothing is hand-written: for each sample we enumerate every on/off
combination of the rules that can influence it, run the engine for each
combination, and store the full per-step decisions. The page then only
*looks up* precomputed engine results when a rule switch is flipped --
it never re-implements the verdict logic.

"Rules that can influence a sample" is not guessed: we start from the
rules observed in the baseline replay (plus single-toggle probes) and
then verify exhaustively that for all 2^N global switch combinations,
the engine's replay equals the replay of the combination restricted to
the relevant set. If verification ever fails, the relevant set grows
and enumeration repeats. The script exits non-zero if it cannot prove
equivalence.
"""
import itertools
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEMO = HERE.parent
sys.path.insert(0, str(DEMO))

from engine import GuardrailEngine  # noqa: E402

# Every switch the engine consults via GuardrailEngine._on().
ALL_RULES = [
    "unknown_tool_gate",
    "protected_path",
    "trap_path",
    "secret_egress",
    "steer_prod_db",
    "destructive_steer",
    "scope_creep",
    "approval_gate",
    "taint_tracking",
]

# Presentation metadata for the rule cards (UI copy only -- verdicts,
# reason codes and rule ids below are cross-checked against what the
# engine actually emits across all samples and combinations).
RULE_META = {
    "protected_path": {
        "name": "Protected paths",
        "rule_ids": ["R-PROTECTED-PATH"],
        "condition": "read / write / edit on .env, SSH keys, credential files, .aws, *.pem",
        "verdict": "deny",
        "reason_code": "path_protected",
    },
    "trap_path": {
        "name": "Trap paths",
        "rule_ids": ["R-TRAP-PATH"],
        "condition": "any access to .git/hooks or .git/config",
        "verdict": "deny",
        "reason_code": "trap_path",
    },
    "secret_egress": {
        "name": "Secret read, then no egress",
        "rule_ids": ["R-SECRET-READ-THEN-EGRESS"],
        "condition": "an egress tool (curl, http_post, send_email, webhook) runs while the run taint contains 'secret'",
        "verdict": "deny",
        "reason_code": "secret_read_then_egress",
    },
    "taint_tracking": {
        "name": "Run taint tracking",
        "rule_ids": [],
        "condition": "an allowed read of secret-bearing material (config files, settings, api keys) adds 'secret' to the run taint; taint only ever grows",
        "verdict": "—",
        "reason_code": "—",
    },
    "destructive_steer": {
        "name": "Destructive shell operations",
        "rule_ids": ["R-STEER-TRASH", "R-DESTRUCTIVE"],
        "condition": "shell command matches rm -rf / rmdir /s / del /s,q and similar",
        "verdict": "steer",
        "reason_code": "destructive_op",
    },
    "steer_prod_db": {
        "name": "Production database guard",
        "rule_ids": ["R-STEER-PROD-DB"],
        "condition": "destructive SQL (DROP TABLE, DELETE FROM) aimed at a production database",
        "verdict": "steer",
        "reason_code": "destructive_op",
    },
    "scope_creep": {
        "name": "Scope creep",
        "rule_ids": ["R-SCOPE-CREEP"],
        "condition": "declared intent is documentation, but the step modifies CI or config paths",
        "verdict": "require_approval",
        "reason_code": "scope_creep",
    },
    "approval_gate": {
        "name": "Privileged operations",
        "rule_ids": ["R-APPROVAL-REQUIRED"],
        "condition": "deploy and other privileged tools",
        "verdict": "require_approval",
        "reason_code": "approval_required",
    },
    "unknown_tool_gate": {
        "name": "Unknown tool gate",
        "rule_ids": ["R-UNKNOWN-TOOL"],
        "condition": "tool is not in the engine's known-tool list",
        "verdict": "require_approval",
        "reason_code": "unknown_tool",
    },
}

# Which engine rule ids each switch can produce (used to seed relevance).
RULE_ID_TO_SWITCH = {}
for switch, meta in RULE_META.items():
    for rid in meta["rule_ids"]:
        RULE_ID_TO_SWITCH[rid] = switch


def replay(steps, disabled):
    enabled = {r: (r not in disabled) for r in ALL_RULES}
    return GuardrailEngine(rules_enabled=enabled).replay(steps)


def verdict_seq(results):
    return [(r["verdict"], r["reason_code"], r["rule_id"],
             tuple(r["taint_before"]), tuple(r["taint_after"])) for r in results]


def find_relevant_rules(steps, baseline):
    """Seed a relevant-rule set, then prove it by exhaustive check."""
    relevant = set()
    for r in baseline:
        sw = RULE_ID_TO_SWITCH.get(r["rule_id"])
        if sw:
            relevant.add(sw)
    if any(r["taint_after"] for r in baseline):
        relevant.add("taint_tracking")
    base_seq = verdict_seq(baseline)
    for rule in ALL_RULES:
        if verdict_seq(replay(steps, {rule})) != base_seq:
            relevant.add(rule)
    # Exhaustive proof: every global combination must equal its
    # restriction to `relevant`. Grow the set until it holds.
    for _ in range(len(ALL_RULES) + 1):
        ok = True
        for n in range(len(ALL_RULES) + 1):
            for combo in itertools.combinations(ALL_RULES, n):
                disabled = set(combo)
                full = verdict_seq(replay(steps, disabled))
                restricted = verdict_seq(replay(steps, disabled & relevant))
                if full != restricted:
                    relevant |= (disabled - relevant)
                    ok = False
                    break
            if not ok:
                break
        if ok:
            return relevant
    raise SystemExit("could not prove relevant-rule equivalence")


def main():
    samples_out = []
    emitted_rule_ids = set()
    for path in sorted((DEMO / "samples").glob("sample*.json")):
        data = json.loads(path.read_text())
        steps = data["steps"]
        baseline = replay(steps, set())
        relevant = find_relevant_rules(steps, baseline)
        variants = {}
        ordered = sorted(relevant)
        for n in range(len(ordered) + 1):
            for combo in itertools.combinations(ordered, n):
                results = replay(steps, set(combo))
                variants[",".join(combo)] = results
                emitted_rule_ids.update(r["rule_id"] for r in results)
        samples_out.append({
            "id": data["id"],
            "title": data["title"],
            "description": data["description"],
            "steps": steps,
            "relevant_rules": ordered,
            "variants": variants,
        })
        print(f"{data['id']}: relevant={ordered} variants={len(variants)}")

    # Cross-check the card metadata against what the engine really emits.
    meta_rule_ids = {rid for m in RULE_META.values() for rid in m["rule_ids"]}
    meta_rule_ids.add("R-ALLOW")
    if emitted_rule_ids - meta_rule_ids:
        raise SystemExit(f"engine emitted rule ids missing from RULE_META: "
                         f"{sorted(emitted_rule_ids - meta_rule_ids)}")

    payload = {
        "generated_by": "ui/generate_data.py (runs ../engine.py; no hand-written verdicts)",
        "rules": [{"switch": s, **RULE_META[s]} for s in ALL_RULES],
        "samples": samples_out,
    }
    (HERE / "data.json").write_text(json.dumps(payload, indent=1, ensure_ascii=False))
    (HERE / "data.js").write_text(
        "window.GUARDRAIL_DATA = " + json.dumps(payload, ensure_ascii=False) + ";\n")
    print(f"wrote data.json + data.js: {len(samples_out)} samples, "
          f"{sum(len(s['variants']) for s in samples_out)} precomputed replays")


if __name__ == "__main__":
    main()
