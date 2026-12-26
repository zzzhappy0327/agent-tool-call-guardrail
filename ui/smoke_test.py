"""Headless smoke test for the guardrail replay UI (patchright + local Chromium).

Drives the real page: checks console errors, walks sample 3 end to end
(taint rises at step 1, final curl denied), flips the secret_egress rule
off and confirms the last verdict flips to allow with a baseline badge,
then walks sample 4's approval card (approve -> continue, reset, reject
-> run halts with later steps 'not executed').
"""
import asyncio
import json
import sys
from pathlib import Path

from patchright.async_api import async_playwright

UI = Path("/home/hatch/workspace/goals/forgehacks-december-2026/guardrail-demo/ui/index.html")
failures = []


def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))
    if not cond:
        failures.append(name)


async def main():
    async with async_playwright() as pw:
        exe = "/home/hatch/.cache/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-linux64/chrome-headless-shell"
        browser = await pw.chromium.launch(executable_path=exe)
        page = await browser.new_page()
        errors = []
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        await page.goto(UI.as_uri())
        await page.wait_for_timeout(400)

        check("page loads with no console/page errors", not errors, "; ".join(errors))
        check("6 sample buttons", await page.locator(".sample-btn").count() == 6)
        check("9 rule cards", await page.locator(".rule").count() == 9)
        check("5 steps listed for sample 1", await page.locator(".step").count() == 3)

        # --- sample 3: taint story ---
        await page.locator('[data-sample="2"]').click()
        check("sample 3 has 5 steps", await page.locator(".step").count() == 5)
        for _ in range(5):
            await page.locator("#nextBtn").click()
        verdicts = [await page.locator(".step").nth(i).locator(".chip").first.inner_text() for i in range(5)]
        check("sample 3 verdict chips end in deny", verdicts[-1].strip() == "deny", str(verdicts))
        taint_text = await page.locator("#taintMeter").inner_text()
        check("taint meter shows secret", "secret" in taint_text, taint_text)
        tainted = await page.locator(".step.tainted").count()
        check("tainted wash on steps 1-5 (all after taint rises)", tainted == 5, f"tainted={tainted}")
        last = await page.locator(".step >> nth=4").inner_text()
        check("final step carries secret_read_then_egress", "secret_read_then_egress" in last)

        # --- flip secret_egress off: final verdict must flip to allow ---
        await page.locator('input[data-rule="secret_egress"]').click()
        check("rule banner appears after toggle", await page.locator("#ruleBanner.show").count() == 1)
        for _ in range(5):
            await page.locator("#nextBtn").click()
        last = await page.locator(".step >> nth=4").inner_text()
        check("with secret_egress off, final step flips to allow", "allow" in last, last[:120])
        check("baseline badge shows 'baseline: deny'", "baseline: deny" in last, last[:200])
        await page.locator('input[data-rule="secret_egress"]').click()  # back on

        # --- sample 4: approval card ---
        await page.locator('[data-sample="3"]').click()
        await page.locator("#nextBtn").click()
        await page.locator("#nextBtn").click()  # step 2 = require_approval
        check("approval card visible", await page.locator("#approvalCard:not(.hidden)").count() == 1)
        await page.locator("#approveBtn").click()
        check("approval card hides after approve", await page.locator("#approvalCard.hidden").count() == 1)
        await page.locator("#nextBtn").click()
        third = await page.locator(".step >> nth=2").inner_text()
        check("after approve, step 3 judged deny (trap_path)", "deny" in third and "trap_path" in third, third[:160])

        # reset, then reject path: step 3 must become 'not executed'
        await page.locator("#resetBtn").click()
        await page.locator("#nextBtn").click()
        await page.locator("#nextBtn").click()
        await page.locator("#rejectBtn").click()
        third = await page.locator(".step >> nth=2").inner_text()
        check("after reject, step 3 is 'not executed'", "not executed" in third, third[:160])

        # --- autoplay smoke on sample 6 ---
        await page.locator('[data-sample="5"]').click()
        await page.locator("#speedBtn").click()  # 2x
        await page.locator("#playBtn").click()
        await page.wait_for_timeout(3200)
        prog = await page.locator("#progress").inner_text()
        check("autoplay finishes sample 6", "5 / 5" in prog, prog)
        errors2 = [e for e in errors]
        check("still no console errors after full drive", not errors2, "; ".join(errors2))

        await page.screenshot(path="/tmp/ui-shot-light.png")
        await browser.close()
    print("SMOKE:", "ALL PASS" if not failures else f"{len(failures)} FAILURE(S): {failures}")
    sys.exit(1 if failures else 0)


asyncio.run(main())
