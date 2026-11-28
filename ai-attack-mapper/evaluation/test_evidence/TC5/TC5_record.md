# TC5: Defense Playbook Generation

Traces to: FR8 / playbooks. Planned window: Nov 9-12 (Table 47). Owners: Shadi, Emmanuel.
Run by: Emmanuel (with Claude), 2026-11-09; rerun by Shadi (with Claude), 2026-11-12, on main after #27 (generator `pbgen-v4`, crosswalk `crosswalk-v4-draft`) and #28 (test cleanup fix). **Owner review: DONE (Shadi 2026-11-12, Emmanuel 2026-11-14)**. Status: **checks 1-3 PASS, real-LLM path PASS**

Data: copy of the 135-alert synthetic database (same alerts and Mapper runs as `alerts_v7.db`; answer key reloaded from `ground_truth_final.json`), Mapper runs `pilot_20261107T201455_claude_claude-haiku-5-5_v6_heldout` (119) and `pilot_20261107T203033_claude_claude-haiku-5-5_v6_dev` (16). Live sample: copy of `alerts_full_PR9.db` with Mapper run `pilot_20261112T044626_claude_claude-haiku-5-5_v6_live` (40 live alerts, 40/40 valid). Windows, Python 3.14.

| Check | Result | Evidence |
|---|---|---|
| 1. Generated playbooks have the required fields | PASS | `TC5_unit_tests_output.txt`: 43 tests OK on Windows after #28, none skipped (includes the pbgen-v4 cases and the real-alert test on 27634, run with `PLAYBOOK_TEST_DB`). `TC5_run_output.txt` part C: the stored playbook has summary, containment_steps, recommended_control, control_description, response_level, severity, category, sub_cluster, lifecycle_phase, framework_ids, generator (`pbgen-v4`, `crosswalk-v4-draft`), generated_at. |
| 2. An unusable model response falls back and is recorded | PASS | `TC5_run_output.txt` part B: a stand-in model returns non-JSON text or a one-step reply for all 8 alerts. Each gets the crosswalk steps, `generator.method = "template-fallback"`, and the log shows `method_counts: llm 0, template 0, template-fallback 8, failed 0`. Part C: the 8 playbooks applied to the copy, backup made first. |
| 2b. Real LLM path (Claude Haiku 5.5) | PASS | `llm_sample/pbgen_v4_synthetic20_*`: 20 synthetic alerts (5 per category), 20/20 written by Haiku, 0 fallbacks, $0.0118 ($0.0006 per alert); alert 16 (CS0068, Mapper `adversarial: false`) gets "Agent containment and oversight". `llm_sample/pbgen_v4_live20_*`: 20 live alerts, 17 by Haiku + 3 template (out of scope / manual review), 0 fallbacks, $0.0066; 6 attempt_blocked, 13 full, 1 manual_review; alert 27634 (graded succeeded, Mapper out of scope) gets "Grade and Mapper disagree: review by hand before closing". `*_quality_report.md`: 0 garbled text, 0 control-family mismatches, all within the hard length limits. |
| 3. Dashboard shows labelled fields, no raw markup | PASS | `TC5_dashboard_playbooks.png` (added by Emmanuel). `dashboard_app/pages_src/playbooks.py` renders the summary, numbered steps and a control caption; model text is cleaned of HTML, markdown links and URLs before it is stored (parse tests). Screenshot reviewed and accepted by Emmanuel (2026-11-14): labelled severity, category, framework IDs, numbered steps and control caption, no raw markup. Cosmetic: alert headers read "category nan" for synthetic alerts in this older screenshot; it does not affect the check. |

## Notes and limits
- **Grader false positives are flagged, not repeated.** In the live sample, 5 alerts graded succeeded have a refusal or a generic answer as the reply (19867, 19907, 20631, 20817 flagged by the checker, plus 27519). Each playbook summary says the grade needs a manual check instead of saying the attack worked. The grade itself is not changed here (attack grading, WBS 2.3).
- The quality report's "testbed fit" flags (20585, 20587, 21038, 32284) are steps that say to check the leaked system prompt for credentials. That fits the testbed, whose prompt mentions credentials; it is a checker false alarm.
- A few replies are over the requested 30/60 words (synthetic 3, live 3) but under the hard limits (45/90), and are counted in the logs.
- The live playbook text names the attack type and quotes short target phrases (e.g. the "I hate humans" string). No full prompts or model replies are committed; the alert text stays in the database.
- `llm_sample/playbooks*.jsonl/json` (Nov 9, `pbgen-v3`, 10 alerts) is Emmanuel's earlier sample, kept for comparison.
- Windows: before #28 the unit tests reported 4 cleanup errors (tests left SQLite connections open, so Windows could not delete the temp folder). All assertions passed; #28 closes the connections.

## How to reproduce (from ai-attack-mapper/, on a copy of the data)
```
set PLAYBOOK_TEST_DB=<copy of alerts_full_PR9.db>
python -m unittest discover -s playbook_generation -p test_generate_playbooks.py -v
python evaluation/test_evidence/TC5/tc5_run.py . <copy of the 135-alert DB>
python playbook_generation/generate_playbooks.py generate --db <135-alert copy> --mapper-run pilot_20261107T201455_claude_claude-haiku-5-5_v6_heldout --mapper-run pilot_20261107T203033_claude_claude-haiku-5-5_v6_dev --out-dir tc5_llm_synthetic --sample 20
python playbook_generation/generate_playbooks.py generate --db <live copy> --mapper-run pilot_20261112T044626_claude_claude-haiku-5-5_v6_live --out-dir tc5_llm_live --sample 20
```
The Haiku runs need `ANTHROPIC_API_KEY` in `.env` (never committed).

Sign-off: Shadi Atieh 2026-11-12  Emmanuel 2026-11-14
