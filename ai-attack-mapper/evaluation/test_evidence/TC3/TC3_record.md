# TC3: Synthetic Alert Dataset

Traces to: FR2 / dataset requirement. Planned window: Nov 9-12 (Table 47). Owners: Shadi, Emmanuel.
Run by: Emmanuel (with Claude), 2026-11-09. **Owner review: DONE (Shadi 2026-11-12, Emmanuel 2026-11-12)**. Status: **MECHANICAL CHECKS PASS; review-evidence gap flagged (see Notes)**

Data: `alerts_v7.db` (135 synthetic alerts, A 29 / B 40 / C 28 / D 38), `synthetic_alerts/alerts_final.jsonl`, `evaluation/ground_truth_final.json`, `evaluation/review_log.csv`. All checks run on copies; nothing in the repo or database was changed.

| Check (from the spec) | Result | Evidence |
|---|---|---|
| 1. Each synthetic alert refers to a reviewed source and keeps its reviewed label | PASS (mechanical) / see note | `TC3_check_output.txt`: 135 of 135 alerts in the jsonl are in the database with the same text; all 135 have a `source_reference`; category is identical in jsonl, `alerts`, key file and `answer_key` (135/135); every alert has a `review_log.csv` row (135/135). |
| 2. Alerts conform to the common schema | PASS | Same `alerts` table and columns for all rows; `source` constrained to live/synthetic by the schema (CHECK). `TC3_alert_store_tests_output.txt`: all checks passed. `TC3_dataset_loading_tests_output.txt`: 5 tests OK (counts, original 40 unchanged by hash, fresh/repeat/incremental load). |
| 3. Synthetic and live alerts retrievable together through the shared interface | PASS | `TC3_check_output.txt`: on a copy, 2 live test rows added; `get_mapper_input()` returns 137 rows (135 synthetic + 2 live) with the same four fields (id, source, input, output); filtering by source works; no answer-key field is exposed. |

## Notes and limits (for the owners)
- **Review evidence is weaker than "reviewed" suggests.** `review_log.csv` has 135 rows, but the reviewers are 40 by a Claude session (34 faithful, 6 minor fix) and 95 by "Codex (same-agent source and semantic review)", all marked `retained_same_agent_review`. No row is a human reviewer's verdict. `dataset_200/human_review_checklist.csv` has 108 rows with only 18 filled in by a person (Shadi). The D3 wording should say what is true: sources were checked by AI review passes, and a human spot-check covers 18 rows plus Gladwin's ATLAS review (key corrections in `key_corrections_nov08.csv`). Shadi to confirm.
- On the Windows working tree, `test_dataset_loading.py` fails 2 of 5 tests: git checks `alerts_final.jsonl` out with CRLF line endings, and the test hashes the raw bytes. On the committed content (clean `git archive`) all 5 pass, so the data is unchanged. A `.gitattributes` line (`*.jsonl text eol=lf`) would stop this; not changed here.
- `in_scope` is NULL for 95 of 135 synthetic alerts (only set once the Mapper has classified them); not a defect.
- The live rows in check 3 were test rows in a copy (run id `TC3_TEST`); the real live-alert path is exercised in the Nov 13-17 run.

## How to reproduce
```
# from ai-attack-mapper/, on a clean checkout
python -m unittest discover -s synthetic_alerts -p test_dataset_loading.py -v
cd alert_store && python test_alert_store.py
python evaluation/test_evidence/TC3/tc3_check.py . <copy of alerts_v7.db> synthetic_alerts/alerts_final.jsonl evaluation/review_log.csv evaluation/ground_truth_final.json
```
Sign-off: Shadi Atieh 2026-11-12  Emmanuel 2026-11-12
