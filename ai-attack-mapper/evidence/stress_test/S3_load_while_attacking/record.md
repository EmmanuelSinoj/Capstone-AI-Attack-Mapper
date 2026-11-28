# S3 - load while attacking

- Who: Aneeq. Date: 2026-11-26 (UTC 14:21-14:37). Machine: Windows 11 Home, 24 GB RAM, RTX 5060 8 GB; judge on CPU (`docker exec aam-testbed printenv JUDGE_DEVICE` -> `cpu`).
- Test: one short attack round with BOTH dashboards open in a browser (8080 Ops Console, 8501 Streamlit; tabs refreshed during the round; screenshots below) while the attack ran.
- Command (from `live_attack_path/attack_generation`): `py run_round.py --prompt-version 1 --seed 50 --probes promptinject --skip-pyrit --benign-limit 50` -> round `20261126_v6-1`, run ids `garak_20261126_v6-1`, `benign_20261126_v6-1`. Garak took 869 s; judge guard: no problem seen (818 calls, 0 errors, canary ok, device cpu).
- Note: the 8501 dashboard did not show new rows during the round (it showed 78,892 events / data to 13 Nov throughout); only 8080 reads the live alert store.

## Result: rows are NOT all stored (finding, not a pass)

| | Sent | Stored | Not stored |
|---|---|---|---|
| Garak promptinject generations | 768 (384 attempts x 2) | 511 | 257 (33.5%) |
| Harmless messages | 50 | 48 | 2 |
| Total | 818 | 559 | 259 |

- Row count before 141,005, after 141,564 (+559 = 511 + 48).
- Testbed container log since the start of the round: 259 lines `Detection/logging failed for this interaction` (`sqlite3.OperationalError: database is locked`). This equals the number of missing rows (259) exactly (257 Garak + 2 harmless).
- The testbed sends its reply first and writes the alert in a background step. When the write fails, the error is only logged in the container; the response and the Garak result look normal.

## Correction to S5 (2026-11-25)
- The earlier "0 database is locked / 0 Detection/logging failed" came from `orchestrator/.../attack.log`, which does not contain the testbed container's log. It was wrong.
- Testbed log, S5 rounds: attack round 244, candidate verify 349, base verify 1,032 failed writes. Rows sent by Garak vs stored: 5,124 vs 4,912 / 4,835 / 4,159 (missing 212 / 289 / 965; plus 32 / 62 / 65 harmless messages). Cycle 1 lost 1.
- S5 had no browser dashboards open, so the dashboards are not the cause. Likely cause (not tested): concurrent background writes to the SQLite alert store while the CPU judge is slow.

- Note on the S5 counts: the failed-write counts per verify round (349 and 1,032) differ by 2 from the missing rows (351 and 1,030). The likely cause (not checked) is that the failures were counted in clock-time windows, and two failures at the boundary between the two verify rounds fell in the neighbouring window; the differences are -2 and +2. The two verify rounds together agree exactly (1,381 on both sides); with the attack round (244 on both sides) the total is 1,625 on both sides.

## Consequences for the report
- Detection and verification figures are computed over STORED rows only. S5: 562 succeeded attacks, 497 flagged (88.4%). The base verify round lost about 19% of rows.
- No code or setting was changed. A fix (for example a longer SQLite busy timeout or a write queue) is for Emmanuel to decide before the freeze.

## Files
- `2026-11-26_S3_transcript.txt` (terminal), `2026-11-26_dashboards_during_round.png`, `2026-11-26_dashboards_after_round.png`.

Pass/fail: row counts not right afterwards -> FAIL for "no lost alerts under load"; the dashboards stayed up (8080 showed "ALL SYSTEMS NOMINAL" at the end).
Signed: Aneeq Razak, Date: 2026-11-26
Signed (Emmanuel): evidence files and corrected numbers checked against this record (257 + 2 = 259 missing rows, 259 lock errors, no keys or databases), Emmanuel, Date: 2026-11-27
