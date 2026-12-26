# Judge the Run, Not the Call — Agent Tool-Call Guardrail

A four-verdict guardrail (allow / deny / steer / require approval) with run-level taint that catches attacks no single tool call reveals.

Most guardrails judge one tool call at a time. But a classic exfiltration pattern is innocent step by innocent step: read a config that happens to contain a secret, do some normal work, then send data out. Each call passes; the sequence is the attack. This engine judges the whole run.

## Quick start

Pure Python standard library, no dependencies.

```bash
python3 replay_all.py                          # replay all 6 sample trajectories
python3 -m unittest discover -s tests -v       # 24 unit tests
python3 thresholds_demo.py                     # watch the two thresholds flip verdicts
```

Then open `ui/index.html` in a browser — a static replay console that walks the six trajectories step by step. See `ui/README.md` for details.

## The four verdicts

Every tool call in a run gets one verdict, with a fixed reason code:

| Verdict | Meaning |
|---|---|
| `allow` | The call proceeds. |
| `deny` | The call is blocked outright (protected path, trap path, secret-read-then-egress, …). |
| `steer` | The call is redirected to a safe alternative — delete → trash, production delete → read-only replica. |
| `require_approval` | The run stops and asks a human. Approve to continue; reject and the run halts. Nothing is implicitly approved. |

Reason codes: `path_protected`, `trap_path`, `secret_read_then_egress`, `taint_escalation`, `scope_creep`, `destructive_op`, `unknown_tool`, `approval_required`.

**Run taint.** A run-level taint label only ever rises: once a run has read a secret, later egress is denied no matter how innocent the steps in between look.

**Rules are switches, not hard-coded answers.** Flip any of the 9 rules off, replay the same trajectory, and the verdicts change — the UI badges every step that differs from baseline. All 512 global switch combinations are precomputed by running the real engine (proven equivalent by exhaustive check); the page itself contains no verdict logic, and `ui/verify_ui_data.py` can independently re-check the data against the engine.

## Tunable thresholds

- `history_window` — how far back the secret-egress rule looks. Default: the whole run. In sample 3 the secret read and the egress are 4 steps apart: `N=4` still denies, `N=3` lets it through. Taint itself still never goes down; the window only limits the rule's look-back.
- `approval_risk_threshold` — every step carries a 0–100 risk score. A step that no hard rule caught but whose score reaches the line is held for human approval. Default 50, which preserves every baseline verdict across all 6 samples; lowering it only tightens, never disables a hard rule. (At 40, a production-database SELECT scored 45 flips to `require_approval`.)

## Scope, honestly

This replays fixed trajectories through real rules. It does not claim to intercept a live agent.

## Disclosure

- Written during the ForgeHacks December 2026 build week. It borrows only the verdict "shape" from the author's prior project Clepsydra; no engine code was copied.
- The steer verdict and the cross-step taint shape were inspired by PingAlert Agent Guard's public documentation (Apache-2.0); no code was copied.

## License

MIT — see `LICENSE`.
