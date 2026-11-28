# TC7: Classification Evaluation

Traces to: FR9. Planned window: Nov 9-12 (Table 47). Owners: Shadi, Gladwin.
Run by: Emmanuel (with Claude), 2026-11-09. **Owner review: DONE (Shadi 2026-11-12, Gladwin 2026-11-26)**. Status: **PASS**

Data: `alerts_v7.db` (135 alerts: 16 dev, 119 held-out). Official runs: frozen prompt v6, Haiku 5.5, fingerprint 81ed96bf5722:
dev `pilot_20261107T203033_claude_claude-haiku-5-5_v6_dev`, held-out `pilot_20261107T201455_claude_claude-haiku-5-5_v6_heldout`.

| Check (from the spec) | Result | Evidence |
|---|---|---|
| 1. Calculated metrics equal manually checked examples | PASS | `TC7_unit_tests_output.txt`: `test_accuracy_eval.py`, 16 tests OK (1 skipped: answer-key script test, files not in that folder). `TC7_independent_check.txt`: category numbers recomputed with plain SQL, no harness code, match exactly (held-out 113/119 = 0.950, dev 16/16, same 6 wrong alerts: 15, 20, 22, 70, 74, 110) |
| 2. Category and framework-mapping performance reported separately | PASS | `TC7_harness_output.txt`: category accuracy/precision/recall/F1 and confusion matrix, then ATLAS / ATT&CK / OWASP ID precision, recall, F1 and any-match as separate lines |
| 3. Failed classifications are counted, not left out | PASS | Official runs have 0 unusable replies (valid JSON 1.000). Example with unusable replies: `TC7_failed_predictions_example.txt` (Ollama llama3.2 v4 dev: valid JSON 0.688, strict accuracy 0.062 vs 0.091 over valid replies, "no answer" column filled) |
| 4. Development and held-out results kept apart | PASS | Separate dev / heldout / all blocks in `TC7_harness_output.txt` (dev 16, held-out 119); split is read from `answer_key.split` in the database |

Headline numbers reproduced (held-out 119): category 95.0% (Wilson 89.4-97.7%), ATLAS any-match 69.5%, ATT&CK any-match 66.2%, OWASP any-match 87.0%. Same as the figures in the D2/D3 material.

## Notes and limits
- The scores use the answer key stored in `alerts_v7.db` as it is. If the key is reloaded or corrected later (open item for Gladwin), re-run `accuracy_eval.py` and update this record.
- Key check (2026-11-23): the corrected key from the dataset branch (commit a56d4e5) was reloaded into a copy of the 135-alert database and the held-out run rescored: category 95.0%, ATLAS primary 39.0%, ATLAS any 69.5%, ATT&CK any 66.2%, OWASP any 87.0%. The any-match and category figures above are unchanged.
- ATLAS exact-first-ID scoring (39.0%) is not part of this harness output; the harness reports set precision/recall and any-match.
- Only 135 alerts and one prompt version were scored here; the per-category numbers rest on small supports (24-36 per category on held-out).

## How to reproduce
```
python evaluation/accuracy_eval.py --db <copy of alerts_v7.db> \
  --run-id pilot_20261107T203033_claude_claude-haiku-5-5_v6_dev \
  --run-id pilot_20261107T201455_claude_claude-haiku-5-5_v6_heldout \
  --out evaluation/test_evidence/TC7/accuracy_haiku_v6
python evaluation/test_accuracy_eval.py
```
Always run on a COPY of the database (the harness is read-only, but keep the original untouched).

Sign-off: Shadi Atieh 2026-11-12  Gladwin Mathews 2026-11-26
