# Stress test evidence (D3)

Branch: `test-evidence-stress`. Everything for the stress tests goes in this folder, one subfolder per scenario.

| Folder | Test | Owner |
|---|---|---|
| S1_persistence_TC9 | Persistence and recovery (TC9) | Aneeq |
| S2_interrupted_cycle | Interrupted cycle, on a DB copy | Aneeq |
| S3_load_while_attacking | Dashboards open during the attack round | Aneeq |
| S4_failure_thresholds | Invalid key, simulated refusals, error and refusal stops | Emmanuel |
| S5_second_cycle_seeds_48_49 | Second full cycle, base v1 | Aneeq |
| S6_clean_rebuild | Rebuild from the written steps only | Gladwin |
| (TC10, expenditure) | Kept with the test cases: `evaluation/test_evidence/TC10/` | Emmanuel |

## What to put in each folder
- `record.md`: who ran it, date, machine (OS, GPU, RAM), commands run, result (pass/fail), and anything unexpected.
- Logs (`.log` or `.txt`), exported tables (`.csv`), screenshots (`.png`).
- File names start with the date and a short label, e.g. `2026-11-26_dry_run.log`.

## Never commit
- `.env`, API keys, tokens, passwords (check screenshots too)
- `alerts.db` or any database copy
- Model files or large downloads

Check the Changes list in GitHub Desktop before every commit.
