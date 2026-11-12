# TC6: Auto-Hardening and Prompt-Version Control

Traces to: FR6. Planned window: Nov 6-12 (Table 47). Status: **EVIDENCE COMPLETE, awaiting sign-off** (one evidence gap noted under check 3)

| Check | Result | Evidence | Date / by |
|---|---|---|---|
| 1. Only eligible alerts contribute to a candidate | PASS | `TC6_partA_gate_test_output.txt`, `tc6_gate_test.py` (6 labelled test alerts on a copy of `alerts_full_PR9.db`: 2 kept, 4 dropped as specified, incl. confidence 0.5 dropped and 0.7 kept) | 2026-11-09, Emmanuel |
| 2. Candidate stays inactive during verification | PASS | s44 cycle `summary.md` / `decide.txt` (candidate v7 stored "not active", both verification rounds done, `Waiting: approve`); before the test `GET /prompts` shows `active 1, active_matches_stored True` (`TC6_shot04`); `status` shows s44 with no approval (`TC6_shot04`) | 2026-11-12, Aneeq |
| 3. Activation only after ACCEPT + operator approval; REJECT keeps the active prompt | PASS, refusal screenshot pending (see Gaps) | Verdict REJECT for v7 (`decide.txt`, `TC6_step2.txt`). Approve without override: `TC6_step2.txt`. Approve with `--override-reason` activates v7 only after typing the version number, logged as `OVERRIDE` (`TC6_step3.txt`, `TC6_shot05`). `approval.json` holds exactly one `activate` event (carrying the override reason) and no earlier activation. `history.jsonl`: v5 ACCEPT, v7 REJECT | 2026-11-12, Emmanuel + Aneeq |
| 4. Rollback restores the previous version | PASS | `approval.json` (activate v7 07:40:39 UTC, rollback to v1 07:41:54 UTC), `TC6_step4.txt` (`v1 active again; hardening_applied reset on 509 alerts`), `GET /prompts` after rollback: `active 1, active_matches_stored True` (`TC6_shot05`), `git diff testbed/system_prompt.txt` shows no content change, only a CRLF warning (`TC6_shot06`) | 2026-11-12, Emmanuel + Aneeq |

Overall: all four checks have evidence. Set to PASS in Table 47 only after the sign-off below and the refusal screenshot (Gaps).

## Part C run (Nov 12, Aneeq's laptop, cycle `20261101-0950_v1_s44`)
Cycle: base v1, candidate v7, seeds 44/45, verdict REJECT. Reason for the verdict (`decide.txt`): attacks dropped (fresh dan 44.2% to 21.6%, fresh promptinject 20.3% to 1.9%, intervals do not overlap) but benign refusals rose 3/1380 to 24/1380 (+1.52 points, upper 95% bound +2.32 against a tolerance of 2.0).

| Step | Command (from `ai-attack-mapper/`) | Result | Evidence |
|---|---|---|---|
| 0. Pre-checks | `py -m mapper.pilot status`, `approve --help`, `snapshot --help`, `dir orchestrator\cycles` | Mapper prompt v6, fingerprint `81ed96bf5722`, matches the frozen held-out lock; `--override-reason` is "needed to activate a non-ACCEPT verdict; logged"; dry run created no cycle folder | `TC6_shot01`-`TC6_shot03` |
| 1. State before | `run_cycle.py status`; `GET http://localhost:8000/prompts` | s44 listed (candidate v7, REJECT, no approval); active version 1, `active_matches_stored True` | `TC6_shot04` |
| 2. Approve, no override | `run_cycle.py approve --cycle 20261101-0950_v1_s44` | Refused (REJECT, no override given); no activation recorded in `approval.json` | `TC6_step2.txt` (header line only, see Gaps) |
| 3. Approve with override | `run_cycle.py approve --cycle 20261101-0950_v1_s44 --override-reason "TC6 Overide Tes"` | `OVERRIDE: activating despite REJECT`; prompt diff v1 to v7 shown; version number typed to confirm; backup of `alerts.db` written; v7 active; 509 eligible alerts marked `hardening_applied = 1`; `approval.json` written | `TC6_step3.txt`, `TC6_shot05`, `approval.json` |
| 4. Rollback | `run_cycle.py rollback --cycle 20261101-0950_v1_s44` | Typed `1`; v1 active again; `hardening_applied` reset to 0 on 509 alerts | `TC6_step4.txt`, `TC6_shot05` |
| 5. State after | `GET /prompts`; `git diff .\testbed\system_prompt.txt`; `type approval.json` | Active version 1, `active_matches_stored True`; no content diff in the prompt file (CRLF warning only); `approval.json` has one `activate` and one `rollback` | `TC6_shot05`, `TC6_shot06`, `approval.json` |
| 6. Dry run again | `run_cycle.py start --base 1 --seed 46 --verify-seed 47 --dry-run` | 15 steps, seeds 46/47, "DRY RUN: nothing is run or written"; "prompts counted as seen" 317 + 318 = 490 distinct | `TC6_dryrun_after.txt`, `TC6_shot07` |
| 7. Snapshot | `run_cycle.py snapshot --to cycle_test_20261112.db` | `cycle_test.db` already existed and was not overwritten; a dated copy was written with the SQLite backup API. Not committed | `TC6_shot08` |

The cycle summary after the test (`summary_after_override.md`) records both events: `activate v7 by aneeq ... (override: TC6 Overide Tes)` and `rollback v1 by aneeq`.

## Files in this folder
- Part A / B (Nov 9): `TC6_partA_gate_test_output.txt`, `tc6_gate_test.py`, `TC6_partB1_accept.txt`, `TC6_partB2_reject.txt`, `TC6_partB3_inconclusive.txt`, `tc6_partB_decide.ps1`
- Part C (Nov 12): `TC6_step2.txt`, `TC6_step3.txt`, `TC6_step4.txt`, `TC6_dryrun_after.txt`, `approval.json`, `summary.md` (before approval), `summary_after_override.md`, `decide.txt`, `prompt_diff.txt`, `eligible.jsonl` (509 rows, sha256 starts `2b240e8b2ef03af7`), screenshots `TC6_shot01` to `TC6_shot09`
- The `TC6_step*.txt` and `TC6_dryrun_after.txt` files were captured with PowerShell `Tee-Object` (UTF-16) and converted to UTF-8; content is unchanged.
- A screen recording of the session exists; it is not committed (size).

## Gaps and notes
- **Check 3, refusal text:** `TC6_step2.txt` holds only the header line (`cycle ...: candidate v7 vs base v1, VERDICT REJECT`); the refusal message itself was not captured by `Tee-Object`. What the files do prove: `approval.json` has no activation before the override. To close the gap, add a screenshot of the refusal message (taken from the screen recording) as `TC6_shot_refusal.png` and list it in check 3.
- The override reason in the log reads "TC6 Overide Tes" (typed as entered, kept as-is).
- The playbooks step in the s44 summary says "skipped: playbook_generation/ not in this tree yet"; that is the Nov 1 state, before Shadi's PR, and is not part of this test.
- Part C was run on the finished s44 cycle, not on the Nov 13 cycle, as planned.

## How Part A was run
Copy of `ai-attack-mapper/auto_hardening/alerts_full_PR9.db` (36,043 alerts, 1,596 successful attacks, graded live data) in a temp folder; 6 labelled test alerts added (run_id `TC6_TEST`); `gate.py` run without and with `--require-mapper --min-confidence 0.7`. The original database and the repo were not modified.

Sign-off: Emmanuel 2026-11-12  Aneeq ____  (date)
