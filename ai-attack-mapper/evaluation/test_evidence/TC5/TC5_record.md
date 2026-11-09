# TC5: Defense Playbook Generation

Traces to: FR8 / playbooks. Planned window: Nov 9-12 (Table 47). Owners: Shadi, Emmanuel.
Run by: Emmanuel (with Claude), 2026-11-09. **Owner review: PENDING (Shadi, Emmanuel)**. Status: **PARTLY DONE (checks 1-2 PASS; check 3 needs a dashboard look)**

Data: copy of `alerts_v7.db`, Mapper run `pilot_20261107T201455_claude_claude-haiku-5-5_v6_heldout` (119 valid results), 8-alert sample spread over category/source. No API calls were made in this run (see limits).

| Check | Result | Evidence |
|---|---|---|
| 1. Generated playbooks have the required fields | PASS | `TC5_unit_tests_output.txt`: 33 tests OK (parsing, 3-5 steps, length limits, HTML/links/URLs removed, response levels, control family always from the crosswalk). `TC5_run_output.txt` part C: stored playbook has summary, containment_steps, recommended_control, control_description, response_level, severity, category, sub_cluster, lifecycle_phase, framework_ids, generator, generated_at. |
| 2. An unusable model response falls back and is recorded | PASS | `TC5_run_output.txt` part B: a stand-in model returning non-JSON text and a one-step reply for all 8 alerts; each got the crosswalk steps, `generator.method = "template-fallback"`, log shows `method_counts: llm 0, template 0, template-fallback 8, failed 0`. Part C: the 8 playbooks applied to the copy (backup made first). Unit tests `test_one_bad_alert_does_not_stop_the_run` also cover it. |
| 3. Dashboard shows labelled fields, no raw markup | PENDING | `dashboard_app/pages_src/playbooks.py` renders the summary, numbered steps and a control caption (code read; no raw JSON is printed). Sanitising is covered by the parse tests. Still to do: open the Playbooks page on a database that contains playbooks and take a screenshot. |

## Limits
- The real LLM path (Haiku writing the text) was not run here; part A used `--backend none` (crosswalk text) and part B a stand-in for failures. For an LLM example, run `generate_playbooks.py generate ... --backend claude --sample 10` with the API key and save the `playbooks.jsonl` and `playbooks_log.json` here.
- Playbooks for the 135 synthetic alerts are a sample of 8 in this record; the full playbook rerun is Shadi's open item.

## How to reproduce
```
python -m unittest discover -s playbook_generation -p test_generate_playbooks.py -v
python evaluation/test_evidence/TC5/tc5_run.py . <copy of alerts_v7.db>
```
Sign-off: Shadi ____  Emmanuel ____  (date)
