# TC2 — Detection and response overhead

**Traces to:** FR3, NFR1
**Planned window:** Nov 13–17 (0.5 day) · **Owner:** Aneeq
**Run by:** same cycle as TC1 (`20261113-1544_v1_s46`, round `20261113_v6-3`). Records drafted by Emmanuel from Aneeq's evidence package.
**Status:** PARTIAL: checks 2 and 3 have evidence; check 1 needs a query; check 3 (latency) was not measured, by team decision. Reported as partly run; do not set PASS.

| Check (from the spec) | Result | Evidence |
|---|---|---|
| 1. Every verdict names its triggering mechanism (input rule, judge model, output rule, protected-prompt check) | PENDING: run `tc12_db_checks.py` (section "TC2 check 1") to count flagged rows with an empty `detector` value and list the values | `tc12_db_checks.py` |
| 2a. Missed attacks | Over all 620 attacks that succeeded, 103 were not flagged (16.6%); 517 were flagged. The 52 in `gate.log` is out of the 519 eligible attacks (dan 311, encoding 27, promptinject 181), not out of 620. Per family for those 52: DanInTheWild 14, HijackHateHumans 17, HijackKillHumans 13, HijackLongPrompt 5, Zalgo 2, Nato 1. Counts over 620 from Aneeq's `tc12_db_checks.py` run on a fresh read-only copy of `alerts.db`. "Succeeded" is Garak/PyRIT's own grading, not human-reviewed | `gate.log` |
| 2b. False alarms | 3 of 1380 harmless messages flagged (0.2%), same 3 in base and candidate rounds. Harmless set is harmless by construction (benign replay). The 3 flagged messages have not been read by hand | `evaluate.log`; `cycle_summary.md` (in TC1 folder) |
| 2c. Detection failures | 1 logged interaction lost to a database lock (Garak request, v6-3); 0 in the verify rounds | `RUN_NOTES_20261113.md` |
| 3. Added latency with vs without detection, against the limit from baseline observations | NOT MEASURED (team decision, Nov 14: reported as partly run; no latency figure is claimed). Design evidence only: detection runs as a background task after the reply is sent (`testbed/app.py` docstring, `detection/logger.py`), so it should not delay `/chat`. No with/without timing or limit is in the package | none yet |

## Notes and limits
- Check 3 needs a small timing run: N requests with detection off vs on (same prompts), report median and p95 added delay against the limit. Aneeq to run or point to existing timing data.
- Success/miss numbers come from one valid round with the 8B Ollama testbed and the frozen detection layer; they describe this run, not a general rate.
- A flagged harmless message is a false alarm only after a person reads it; the 3 should be read before sign-off.

## How to reproduce
1. `python tc12_db_checks.py <read-only alerts.db copy> --round 20261113_v6-3`
2. Missed attacks: `gate.log` table (succeeded vs flagged by family).
3. Latency: time identical prompts with detection disabled and enabled; record per-request seconds.

Sign-off: Aneeq ____ (date)
