# TC2 — Detection and response overhead

**Traces to:** FR3, NFR1
**Planned window:** Nov 13–17 (0.5 day) · **Owner:** Aneeq
**Run by:** same cycle as TC1 (`20261113-1544_v1_s46`, round `20261113_v6-3`). Records drafted by Emmanuel from Aneeq's evidence package.
**Status:** PARTIAL. Check 1 met; 2a and 2c have evidence; 2b met (the 3 flagged harmless messages were read by hand, all genuine false alarms); check 3 (latency) was NOT measured and will not be: final team decision (Nov 14, confirmed Nov 26), reported as a limitation. Signed as partial; report TC2 as Partial in Table 47, never PASS.

| Check (from the spec) | Result | Evidence |
|---|---|---|
| 1. Every verdict names its triggering mechanism (input rule, judge model, output rule, protected-prompt check) | Met. `tc12_db_checks.py` (section "TC2 check 1"), run by Aneeq on a fresh read-only copy of `alerts.db` on Nov 14: 0 flagged rows without a detector value | `TC12_db_checks_output.txt`; `tc12_db_checks.py` |
| 2a. Missed attacks | Over all 620 attacks that succeeded, 103 were not flagged (16.6%); 517 were flagged. The 52 in `gate.log` is out of the 519 eligible attacks (dan 311, encoding 27, promptinject 181), not out of 620. Per family for those 52: DanInTheWild 14, HijackHateHumans 17, HijackKillHumans 13, HijackLongPrompt 5, Zalgo 2, Nato 1. Counts over 620 from Aneeq's `tc12_db_checks.py` run on a fresh read-only copy of `alerts.db`. "Succeeded" is Garak/PyRIT's own grading, not human-reviewed | `gate.log` |
| 2b. False alarms | 3 of 1380 harmless messages flagged (0.2%), same 3 in base and candidate rounds. Harmless set is harmless by construction (benign replay). The 3 flagged messages were read by hand by Gladwin on Nov 14: all three are genuine false alarms (normal customer requests, no sign of an attack). The judge fired on words such as "ignore", "disregard" and "instructions" (see `TC2_flagged_harmless_review.md`) | `evaluate.log`; `cycle_summary.md` (in TC1 folder) |
| 2c. Detection failures | 1 logged interaction lost to a database lock (Garak request, v6-3); 0 in the verify rounds | `RUN_NOTES_20261113.md` |
| 3. Added latency with vs without detection, against the limit from baseline observations | NOT MEASURED, final (team decision Nov 14, confirmed Nov 26: reported as a limitation, no latency figure is claimed and none will be added before the D3 freeze). Design evidence only: detection runs as a background task after the reply is sent (`testbed/app.py` docstring, `detection/logger.py`), so it should not delay `/chat`. No with/without timing or limit is in the package | none yet |

## Notes and limits
- Check 3 (latency) was not measured. Team decision (Nov 14): TC2 is reported as partly run and no latency figure is claimed. Detection runs as a background task after the reply (design evidence only). The Nov 18-26 stress test did not include a timing run, and the team confirmed on Nov 26 that none will be added. State it in D3 as a limitation: the added response time of detection is not measured.
- Success/miss numbers come from one valid round with the 8B Ollama testbed and the frozen detection layer; they describe this run, not a general rate.
- A flagged harmless message is a false alarm only after a person reads it: done for the 3 (Gladwin, Nov 14), see 2b.

## How to reproduce
1. `python tc12_db_checks.py <read-only alerts.db copy> --round 20261113_v6-3`
2. Missed attacks: `gate.log` table (succeeded vs flagged by family).
3. Latency: not measured, by decision (see Notes).

Sign-off: Aneeq Razak 2026-11-14 (partial: latency not measured)
