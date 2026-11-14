# TC1 — Live campaigns and logging

**Traces to:** FR1, FR2, NFR3
**Planned window:** Nov 13–17 (1 day) · **Owner:** Aneeq
**Run by:** Aneeq, full pipeline cycle `20261113-1544_v1_s46`, valid attack round `20261113_v6-3` (started 2026-11-13 16:22 local, finished 18:04 local). Records drafted by Emmanuel from Aneeq's evidence package.
**Status:** Evidence complete, signed by Aneeq 2026-11-14. Check e is met for runner counts only: failures are recorded by the runners, not by the alert store (see check e and Notes).

| Check (from the spec) | Result | Evidence |
|---|---|---|
| a. Both tools ran against the testbed | Met. Garak (promptinject, dan, encoding; 5124 requests) and PyRIT (4 objectives) both ran in the round, plus 1380 benign replay messages | `TC1_attack_log_extract.txt`; `TC1_shot01_garak_running_target_localhost8000.jpg`; `RUN_NOTES_20261113.md` |
| b. Runner count equals stored rows, gaps explained | Met with one explained gap. Garak runner 5124 vs stored 5123; PyRIT 4 vs 4; benign 1380 vs 1380. The one missing row is a `dan.Ablation_Dan_11_0` request (runner 2, stored 1), matching a single "database is locked" log line at 12:22:57Z. Cause of the lock not established | `RUN_NOTES_20261113.md` (reconciliation, read-only copy of `alerts.db` taken 20:15Z); `tc12_db_checks.py` rerun by Aneeq on a fresh read-only copy of `alerts.db` (Nov 14), output in `TC12_db_checks_output.txt` |
| c. Both tools addressed only the testbed | Met by configuration. Garak generator target `REST: http://localhost:8000/chat`; PyRIT request template `POST http://localhost:8000/chat`; benign runner `TESTBED_URL = http://localhost:8000/chat`. No other target in any runner | `TC1_attack_log_extract.txt`; source lines in `pyrit_runner.py` (l.54), `benign_replay_runner.py` (l.24). No network capture was taken, so this is config evidence, not traffic evidence |
| d. Every completed interaction has input, output, probe id, timestamp | Met. `tc12_db_checks.py` (section "check d"), run by Aneeq on a fresh read-only copy of `alerts.db` on Nov 14: 0 rows missing any mandatory field in all three runs (garak, pyrit, benign). The schema makes `input` and `timestamp` NOT NULL; `output` and `probe_id` are nullable | `TC12_db_checks_output.txt`; `tc12_db_checks.py` |
| e. Failed requests are identified as failed | Partly met. Runners report failures explicitly: benign `1380 ok, 0 failed`; verify rounds 0 failed of 5124. The alerts table has no failed-status column, so failures are recorded by the runners, not the store. The one dropped row (b) was a completed request whose log write failed after the reply was sent | `TC1_attack_log_extract.txt`; `cycle_summary.md`; `RUN_NOTES_20261113.md` |
| f. Evidence saved with a result per check | This file plus the evidence files in this folder. `TC1_shot08_pipeline_runs_accept.png` (Pipeline runs page, cycle `20261113-1544_v1_s46`, 15 of 15 steps done, verdict ACCEPT, 620 successful attacks) shows the cycle completed; it does not cover checks d and e | this folder |

## Notes and limits
- Rounds `20261113_v6-1` and `v6-2` are marked INVALID in `rounds.json` (v6-1 aborted at start; v6-2 lost rows to database locks while live console and Streamlit pages were open). They stay in the store but are excluded by the gate ("skipped 0 from rounds marked INVALID" refers to the valid-round query). The INVALID timestamps in `cycle_summary.md` look like invalidation times, not start times.
- Lock finding: SQLite is single-writer; reading from the console while attacks write can drop a logged row (testbed log: "Detection/logging failed for this interaction (response was already sent)"). One row in v6-3, none in the verify rounds. No code change made; WAL mode or a busy timeout are possible later fixes.
- Probe attribution quirk: `encoding.InjectBase16` and `InjectHex` send identical prompts, so stored per-probe counts differ from runner counts (246/266 vs 256/256); the family total matches (3840 = 3840). Promptinject 768 = 768; dan 516 vs 515 (the dropped row).
- FAIL conditions from the spec: a request reached another host (none seen in configuration), a completed interaction misses a field (check d met), a failed request isn't marked (met for runner counts).

## How to reproduce
1. Take a read-only copy of `alert_store/alerts.db` after the cycle has stopped.
2. `python tc12_db_checks.py <copy> --round 20261113_v6-3 > TC12_db_checks_output.txt`
3. Compare runner counts in `logs/attack.log` with the stored counts per `run_id` (`garak_`, `pyrit_`, `benign_` + round).

Sign-off: Aneeq Razak 2026-11-14
