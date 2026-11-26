# S2 - interrupted cycle

- Who: Aneeq. Date: 2026-11-26 (UTC 13:14-15:00). Machine: Windows 11 Home, 24 GB RAM, RTX 5060 8 GB; judge on CPU.
- Setup: copy of the alert store made with `py orchestrator/run_cycle.py snapshot --to ...\alert_store\s2_test.db` (the live `alerts.db` was not used).
- Start: `py orchestrator/run_cycle.py start --base 1 --verify-seed 50 --db s2_test.db --attack-round 20261125_v6-1 --probes promptinject --skip-pyrit --benign-limit 50 --name s2_interrupted --stop-after gate` (dry run first; reuses graded round 20261125_v6-1, so no new attack seed was used).
- Interruption (between 13:15 and 13:17 UTC, during step 3 classify, a few minutes after the cycle started): `docker compose stop` (ollama, testbed, dashboard) in a second window, then Ctrl+C in the cycle window.
- State after the interruption (`status --cycle s2_interrupted`): attack done, grade done, **classify interrupted**, all later steps pending.
- Recovery: `docker compose up -d` (ollama healthy after 16 s, testbed and dashboard started), then `py orchestrator/run_cycle.py resume --cycle s2_interrupted --stop-after gate`.

## Result: PASS
- Resume started at step 3 (classify) and did not repeat attack or grade (`logs/grade.log` is unchanged since 13:14:40). Classify restarted from the beginning on a fresh `mapper_results.db` with a new Mapper run id (`pilot_20261126T131740_...`) - an interrupted step is re-run in full, by design.
- Steps classify, import, playbooks, gate finished; the cycle then stopped at `gate` as requested. Final state: attack, grade, classify, import, playbooks, gate = done; the rest pending.
- Mapper: 2,769 alerts; 2,624 valid, 3 errors, 142 refused by the API (`failed_calls.txt`, `refused_calls.txt`). Eligible for hardening: 457 (dan 267, encoding 18, promptinject 172). Same alerts and prompt as S5 gave 453 eligible; the small difference is normal run-to-run variation of the Mapper.
- No Garak process was running at the interruption (it happened during the Mapper step), so there was nothing to clean up. No Garak or PyRIT round was started in this cycle.

## Row counts (copy `s2_test.db`; live `alerts.db` for comparison)
| | alerts | mapper_results |
|---|---|---|
| Copy, before the import (backup `s2_test.db.bak-pre-mapper-import-...`) | 141,005 | 6,974 |
| Copy, after the cycle | 141,005 | 9,743 (+2,769) |
| Live `alerts.db` after S2 | 141,564 | 6,974 (unchanged) |

- Alerts in the copy: no change (141,005 before and after); mapper_results grew by exactly the 2,769 imported rows. The import log says "integrity: ok"; the import script made a backup first.
- Live `alerts.db` rows rose from 141,005 to 141,564 only because of the S3 round, and its mapper_results stayed at 6,974, so the live store was not touched by S2.

## Why it stops at gate
Rounds after the gate (harden, verify_candidate, verify_base) write to the live alert store and the prompts folder, not to the copy, so running them in a test would change the real data. The README's own snapshot test also stops at `gate`. Seeds 50/51 were therefore not used up (seeds are only recorded when a round uses them).

## Cost and time
- Classify cost for the interrupted run (a few minutes) plus the full re-run: USD 2.87 (balance before S2 39.42, after 36.55; only the Mapper calls cost money, the S3 round that ran at the same time uses the local model).
- Duration: about 1 h 45 min including the playbooks step (about 40 min).

Pass/fail: PASS.
Signed: Aneeq Razak, Date: 2026-11-26
Signed (Emmanuel): evidence files checked against this record (state, counts, logs, no keys or databases), Emmanuel, Date: 2026-11-26
