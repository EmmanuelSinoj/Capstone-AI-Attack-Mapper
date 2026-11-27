# S5 - second full cycle (attack seed 48, verify seed 49)

- Who: Aneeq. Date: 2026-11-25 (UTC). Machine: Windows 11 Home, 24 GB RAM, RTX 5060 Laptop 8 GB; judge on CPU (JUDGE_DEVICE=cpu in override).
- Cycle: 20261125-0911_v1_s48. Base prompt v1, candidate v9 (stored, NOT activated).
- Start: `py orchestrator/run_cycle.py start --base 1 --seed 48 --verify-seed 49` (dry run first; resume with `resume --cycle ...`).

## Result
- Verdict: **ACCEPT** (v9 vs v1). decide checks: failed_requests, attacks_drop, benign, no_regression all True.
- Attacks: 562 succeeded; 65 of them not flagged by detection (497/562 = 88.4% flagged; from gate.log).
- Mapper: 2769 alerts classified; 2614 valid, 3 errors, 152 refused by the API. Eligible for hardening: 453 (dan 267, encoding 18, promptinject 168).
- Harmless refusals v9: 11/1380 (0.8%); list in utility_1_9_20261125121126.csv (needs manual read).
- Cost: USD 2.86 (balance 42.28 -> 39.42).

## Unexpected
- classify first failed: 2769/2769 HTTP 401 "invalid x-api-key" (06:59Z). Cause: the clone's .env still held the old key; fixed by copying the new key into that .env. Cycle resumed with `resume --only classify`, then plain `resume`. Run state shows the stop at the 5% failure limit worked as designed. The 401 lines remain at the top of logs/classify.log.
- Correction (2026-11-26): the earlier 'S3 observation: 0 database is locked' was wrong; it came from attack.log, which does not hold the testbed's log. The testbed container log shows 244 / 349 / 1,032 failed alert writes ('database is locked') in the attack / candidate-verify / base-verify rounds, in the same range as the rows missing from the alert store (Garak sent 5,124 per round; stored 4,912 / 4,835 / 4,159, so 212 / 289 / 965 missing). The two are not reconciled row for row. See S3_load_while_attacking/record.md. Numbers in this record (562 succeeded, 497 flagged) are over stored rows only.

## Pass/fail
Pass (cycle completed, verdict ACCEPT, nothing activated).
Signed (Aneeq): Aneeq Razak, Date: 2026-11-26
Signed (Emmanuel): evidence files checked against this record (verdict, counts, logs, no keys or databases), Emmanuel, Date: 2026-11-26
