# Full-cycle script (WBS 8.2)

`run_cycle.py` runs one auto-hardening cycle end to end and stops before anything goes live. Run it from the `ai-attack-mapper` folder on the testbed machine.

```
python orchestrator/run_cycle.py start --base 1 --seed 42 --verify-seed 43 --dry-run   # print the plan
python orchestrator/run_cycle.py start --base 1 --seed 42 --verify-seed 43
python orchestrator/run_cycle.py status
python orchestrator/run_cycle.py resume --cycle <name> [--only <step>] [--stop-after <step>]
python orchestrator/run_cycle.py approve --cycle <name> [--override-reason "..."]
python orchestrator/run_cycle.py rollback --cycle <name>
python orchestrator/run_cycle.py snapshot --to cycle_test.db
```

Steps: attack, grade, classify, import, playbooks, gate, harden, verify_candidate, grade_candidate, verify_base, grade_base, utility, decide, evaluate, summary. The full list with the exact command each step runs is in the docstring of `run_cycle.py`; `--dry-run` prints them with real paths.

## Before the first real run

1. **Machine settings** (optional) go in `orchestrator/config.local.json` (git-ignored; copy `config.local.example.json`). Its keys override `config.json`, so pulls never conflict. In a normal clone you need only one key:
   - `python`: the venv Python that has Garak and PyRIT (`run_round.py` starts them with it). Not needed if you run `run_cycle.py` with that venv's Python.
   The folder keys default to the clone itself and should stay unset unless your layout differs: `root` (folder with `attack_generation/`, `auto_hardening/`, `testbed/`), `compose_dir` (where `docker-compose.yml` is), `alert_store` (the folder docker-compose mounts at `/app/alert_store`), `mapper_dir` (the `mapper` package). They must point at the tree the running testbed writes to, or rounds and annotate use different databases. A wrong path stops the script at once.
   Before the first run, create the empty store once: `python -c "import sys; sys.path.insert(0,'alert_store'); from alert_store import init_db; init_db('alert_store/alerts.db')"` (run from `ai-attack-mapper`). `alerts.db` is git-ignored, so a fresh clone has none.
2. `commands.classify` is set: Gladwin's live runner (`python -m mapper.pilot --db {mapper_db} run --backend claude --model claude-haiku-5-5 --split live --ids-file {ids_file}`). Just before it runs, the script makes `{mapper_db}` (`<cycle folder>/mapper_results.db`) as a backup-API copy of the alert store with `mapper_results` emptied, so the runner finds the alerts and the file holds exactly one run for the import. The runner prints `MAPPER_RUN_ID <id>`. Needs `ANTHROPIC_API_KEY` in `.env`.
3. `commands.import` is already set: Aneeq's `import_mapper_results.py --expect-round <round> --apply` in the container (it checks the ids and backs up the alert store first).
4. `commands.playbooks` and `commands.evaluate` can stay `null`; those steps are skipped and noted in the summary.

Each cycle's `mapper_results.db` is a full copy of the alert store; delete old ones when disk space matters (they are not committed).

## Testing without touching alerts.db

```
python orchestrator/run_cycle.py snapshot --to cycle_test.db
python orchestrator/run_cycle.py start --base 1 --db cycle_test.db --attack-round <existing graded round> --stop-after gate
```

The snapshot uses the SQLite backup API. With `--attack-round` no new round is run; `--stop-after gate` stops before anything is stored on the testbed. Classify still makes real Claude calls. Seeds are only reserved when a round actually runs, and a cycle's eligible prompts only count as seen once it has built a new prompt version, so a rehearsal leaves both untouched.

## Rules

- Only `approve` activates a version; it shows the diff and asks you to type the version number. A REJECT can be activated only with `--override-reason` (logged); an INCONCLUSIVE never (re-run the check instead).
- `hardening_applied` is set only for that cycle's eligible alerts, only after activation succeeded; `rollback` re-activates the base and clears it.
- All alert-store writes (annotate, Mapper import, hardening_applied) run inside the testbed container. The import script backs up the alert store itself; `approve` makes a backup in `alert_store/backups/` first.
- Seeds are recorded in `seeds_used.json` when a round uses them and cannot be reused by another cycle. Both verification rounds use the same seed and the same flags.
- An interrupted or failed round is marked INVALID in `rounds.json`; `resume` runs a new one. If the attack round's judge scores are missing, the round is replaced (the gate would skip it).
- Failed Mapper calls are counted in two groups. Errors (network, key, rate limit, broken reply) stop the cycle above `max_failed_calls_pct` (5%). Calls the API refused are listed in `refused_calls.txt` and stop the cycle only above `max_refused_calls_pct` (10%). `summary.md` shows both counts.
- The prompts the clauses were written from (eligible prompts of every cycle) count as seen, so `decide.py --variants fresh` only judges held-out prompts.
- `skip_families` comes from `config.json`; target families come from `harden.py`'s history entry for the new version.
- Two verification rounds plus the utility check take about 4–5 hours.

## Cycle folder

`cycles/<name>/`: `state.json`, `summary.md`, `decide.txt`, `approval.json` are committed; logs, `eligible.jsonl`, `live_results.jsonl`, the utility csv, id lists and the prompt diff stay local (`.gitignore`). Keep the local files: the next cycles read every cycle's `eligible.jsonl` for the seen set.
