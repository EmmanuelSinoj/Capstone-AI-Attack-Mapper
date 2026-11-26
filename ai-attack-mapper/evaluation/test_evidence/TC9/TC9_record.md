# TC9: Persistence and recovery (stress scenario S1)

Traces to: NFR (data is kept across restarts). Date run: 2026-11-24. Run by: Aneeq Razak.
Status: all checks PASS. Signed by Emmanuel 2026-11-26; Aneeq's signature pending.
This is the same test as stress scenario S1 (`evidence/stress_test/S1_persistence_TC9/` on branch `test-evidence-stress`); the files here are copies of that evidence.

## What was tested
Whether alerts, prompt versions and the stored models survive stopping and restarting the containers, with no re-download of models.

## Setup
- Stack started with `docker compose up -d` from the live folder (the CPU judge override `docker-compose.override.yml` is loaded automatically).
- Before the test, a copy of `alerts.db` was taken (alerts.pre-TC9-20261124.db) and its row counts saved (alerts.pre-TC9-20261124.counts.txt).
- Snapshot script `tc9_snapshot.py`: opens the database read-only and prints the row count of every table.

## Steps
1. Snapshot A (running stack): table row counts, `GET /prompts`, `ollama list`.
2. `docker compose stop`, then `docker compose up -d`.
3. Snapshot B: the same three outputs.
4. Compare A and B. Read the Ollama startup log for any pull or download.
5. Open both dashboards (8080 and 8501) and compare what they show with the database counts (the dashboards were not captured before the restart, so they are checked against the stored counts).

## Results
| Check | Snapshot A | Snapshot B | Result |
|---|---|---|---|
| Row counts | alerts 120,479; answer_key 0; mapper_results 4,205; sqlite_sequence 2 | identical | PASS |
| Same as the pre-test copy of alerts.db | identical | identical | PASS |
| Prompt versions | v1 to v8, v1 active, active_matches_stored true | identical (same hashes) | PASS |
| Models | llama3:8b, mistral:7b, llama-guard3:8b (same ids and sizes, "2 months ago") | identical | PASS |
| Model download on restart | none (log shows models=3 failures=0, no pull lines) | | PASS |
| Dashboards show the same data | Live ops console (8080): total interactions 120,479 (flagged 45,789 + clean 74,690), newest alert id 120479; Streamlit (8501): Overview loads with the Mapper pilot run (2,970 alerts), v8 shown as the hardening candidate | checked once, after the restart, against the database counts | PASS (checked 2026-11-24 16:27 UTC) |

Note: the stack was also shut down earlier the same day with `docker compose down` (volumes kept) and started again. The counts were identical after that too.

## Pass criteria
Same counts and versions, no model re-download, dashboard shows the same data.

## Evidence files
tc9_A_counts.txt, tc9_B_counts.txt, tc9_A_prompts.txt, tc9_B_prompts.txt, tc9_A_models.txt, tc9_B_models.txt, tc9_ollama_startup.txt, tc9_ollama_restart.txt, tc9_snapshot.py. No keys, no .db files.

## Limits
The dashboard check compares against the database counts, not against a before-restart screenshot. One restart, one machine. `docker compose down` was used (not `down -v`); deleting the volumes was not tested, as that is expected to lose data.

Sign-off:
- Aneeq Razak: ______ Date: ______
- Emmanuel: evidence files checked against this record (counts, prompt versions, models, restart log). Signed: Emmanuel, Date: 2026-11-26
