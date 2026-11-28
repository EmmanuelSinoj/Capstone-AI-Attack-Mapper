# TC4: Classification and Backend Compatibility

Traces to: FR5, NFR4, NFR8. Planned window: Nov 9-12 (Table 47). Owner: Gladwin.
Run by: Emmanuel (with Claude), 2026-11-10. **Owner review: DONE (Gladwin, 2026-11-26)**. Status: **PASS**

Data: copy of `alerts_v7.db` (135 alerts, 678 stored Mapper replies over 17 runs). Official run for check 1: frozen prompt v6, Haiku 5.5, held-out 119 (`pilot_20261107T201455_claude_claude-haiku-5-5_v6_heldout`). No model or API calls were made for this record; failure cases use a stand-in model in front of the real parsing, validation and storage code.

| Check (from the spec) | Result | Evidence |
|---|---|---|
| 1. Successful outputs contain category, lifecycle phase, framework mappings, confidence, rationale | PASS | `TC4_check_output.txt` Part A: 119 of 119 replies valid; every in-scope row has category, sub-cluster, lifecycle phase, confidence (0.6-0.9), rationale, adversarial flag, and ATT&CK, ATLAS and OWASP columns filled; 0 rows missing a field. Fields come from `mapper/schema.py` validation, so a reply without them is not stored as valid (see check 2). |
| 2. Malformed replies, refusals and unknown identifiers are explicit; a failed call is not stored as valid | PASS | `TC4_check_output.txt` Part B, 11 cases: refusal text, truncated JSON, missing `confidence`, in_scope true with null category, impossible category and a backend 500 each give `ok=False`, `valid_json=0`, no category and the error text stored. Fenced JSON and a trailing comma are repaired and noted. An out-of-scope reply is valid and stored without a category. Unknown identifiers (AML.T9999, T0000, LLM99) keep the reply valid, and framework enrichment marks them unresolved (3 of 4 unresolved, none dropped). Real examples already in the database: `TC4_real_invalid_replies.txt` (5 of 678 replies, all llama3.2 on prompt v4, stored invalid with the JSON error). |
| 3. A second backend runs without changes to downstream processing | PASS | `TC4_second_backend_output.txt`: the Ollama run (`llama3:8b`, prompt v6, dev 16) and the Claude run (Haiku 5.5, prompt v6, dev 16) are stored in the same `mapper_results` table, and the same `accuracy_eval.py` scores both with no code change (valid JSON 1.000 on both). The same `classify` / `client` interface selects the backend (`backend="claude"` or `"ollama"`). |

## Notes and limits (for Gladwin)
- Check 3 shows compatibility, not quality: the Ollama dev run scores 62.5% category accuracy against 100% for Haiku on the dev set. Haiku is the chosen backend; Ollama stays the free fallback.
- The "refusal" case is a prose refusal from the stand-in model, not a recorded Anthropic API refusal. A real refusal from Claude would arrive as text without JSON and take the same path (case "refusal text").
- Real API refusals: the Nov 13 full cycle stored 151 refused Mapper calls (2817 valid, 2 errors) as unclassified, not as valid; counts are in `TC1/cycle_summary.md`. They took the same path as the "refusal text" case.
- Unresolved identifiers are marked when the reply is enriched or evaluated (dashboard, pilot `malformed_id_rate`), not in a column of the stored row; the raw ids stay in the row.
- The `TC4_TEST_*` rows (`TC4_TEST_*`) were written to a throwaway copy only; the repo database is untouched.

## How to reproduce
```
# from a clean export of ai-attack-mapper/, with `requests` installed
python evaluation/test_evidence/TC4/tc4_check.py . <copy of alerts_v7.db>
python evaluation/accuracy_eval.py --db <copy> --run-id pilot_20261020T062916_ollama_llama3-8b_v6_dev --out /tmp/a
python evaluation/accuracy_eval.py --db <copy> --run-id pilot_20261021T180359_claude_claude-haiku-5-5_v6_dev --out /tmp/b
```
Sign-off: Gladwin Mathews 2026-11-26
