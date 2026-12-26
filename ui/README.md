# Guardrail Replay UI

Static single-page replay console for the guardrail demo (design v2:
trajectory replayer, run-taint colouring, rule-switch replays, approval
cards). No build step, no server, no network calls.

## Open it

Open `index.html` in any modern browser (double-click / File → Open).
It loads `data.js` from the same folder — keep the two files together.

## What you can do

- Pick one of the 6 trajectories; step through it with Prev / Next,
  autoplay (Play, 0.5× / 1× / 2×), or the arrow keys / spacebar.
- Watch the **run taint** meter: once a step taints the run, every later
  step is tinted and carries a `taint carried` chip. Sample 3 is the
  showcase — innocent steps, then the egress is denied.
- Flip any of the 9 **rule switches** off: the same trajectory is
  re-judged instantly, and steps whose verdict changed get a
  `baseline: …` badge. A banner counts how many verdicts moved.
- When a step returns **require_approval**, an approval card appears.
  Approve to continue the run; reject and the run stops — later steps
  are marked *not executed*. Nothing is ever implicitly approved.
- Click any judged step for the full decision record (stage, rule id,
  reason code, explanation, steer target, taint before → after).

## Where the verdicts come from

The page contains **no verdict logic**. `generate_data.py` runs the real
`../engine.py` over every sample, for every on/off combination of the
rules that can influence that sample (combinations are proven equivalent
to all 512 global switch combinations by exhaustive check), and writes
the results to `data.js` / `data.json`. The page only looks results up.

Regenerate after changing `engine.py` or the samples:

```sh
python3 generate_data.py     # rewrites data.js + data.json
python3 verify_ui_data.py    # re-checks data.json against a fresh engine
python3 smoke_test.py        # optional: headless-browser drive-through
```
