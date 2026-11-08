# Evaluation

**Owner:** Shadi. This folder holds the answer key and the scores. **The Mapper must never see this folder.**

## 7.1 Classification Accuracy Harness: `accuracy_eval.py`

Scores finished Mapper runs against the answer key. It never calls a model: Gladwin's runner (`python -m mapper.pilot run ...`) classifies the alerts, and this script only reads the results. It opens the database read-only, so it runs on the host.

```
python evaluation/accuracy_eval.py --db my_test.db \
    --run-id <dev run id> --run-id <held-out run id> \
    --out evaluation/accuracy_<name>
```

| Option | What |
|---|---|
| `--run-id` | a `mapper_results.run_id`; repeat the flag for the dev run and the held-out run |
| `--split` | `all` (default): every split separately, the headline and combined. `dev`, `heldout` or `headline`: that group only |
| `--out` | output path without extension |

**Outputs**

- `<out>.json`: everything below, per split, plus the misclassified alerts.
- `<out>_confusion.csv`: confusion matrix per split. Rows are the true category A–D; columns are the predicted category A–E or "no answer".
- `<out>_per_category.csv`: precision, recall, F1 and support per category, plus macro and weighted averages.
- A printed summary.

**What it reports, per split.** Dev and held-out are always separate, as D2 US9 requires, because the prompt was tuned on dev. Alerts that have no split, such as alerts added after `assign_split.py` ran, are reported as `unsplit`. The loader leaves their split empty, and `assign_splits()` refuses to redraw. **`headline (not dev)`** combines every alert the prompt was not tuned on (held-out plus unsplit). With the 135-alert set that is 24 + 95 = 119 alerts, with the 16 dev alerts reported separately. `all` combines everything. The split is always read from the database (`answer_key.split`), never from the key file.

- **Category:** accuracy over valid replies, and strict accuracy (an unusable reply counts as wrong), each with a 95% Wilson interval. Also per-category precision, recall, F1 and support (one-vs-rest), macro and weighted averages, and the confusion matrix.
- **Sub-cluster:** accuracy, exact and ignoring case and punctuation.
- **In-scope and adversarial:** accuracy.
- **Framework IDs** (ATLAS, ATT&CK, OWASP LLM): set precision, recall and F1, pooled over the alerts whose key lists IDs for that framework, plus "any match" (at least one correct ID). An alert whose key has no IDs for a framework is skipped for that framework and counted, the same as `mapper/pilot.py`. In the 151-alert set this covers the 5 deliberately unasserted ATLAS mappings, and the many alerts with no ATT&CK or OWASP IDs. Revoked IDs are mapped to their current replacement on both sides.
- **Valid-JSON rate.**

**Notes**

- Each reply is one prediction, so a run with `--repeats 3` counts each alert three times, as `mapper.pilot score` does.
- Live alerts have no answer key. They are skipped and counted in `meta.unscored_replies`.
- Its numbers match `mapper.pilot score` for category, sub-cluster and confusion. Framework precision and recall differ slightly: `pilot score` averages per alert, while this script pools the IDs over all alerts.
- With 24 held-out alerts, one alert moves accuracy by about 4 points. Report the interval.

Tests (standard library only): `python3 evaluation/test_accuracy_eval.py`

## 7.2 Defensive Effectiveness Harness: `defense_eval.py`

Compares the base prompt version with the candidate after one hardening cycle. **Reporting only:** `auto_hardening/decide.py` gives the official ACCEPT / REJECT / INCONCLUSIVE verdict. This script shows that verdict next to the numbers and never changes it. Read-only, runs on the host, standard library only.

```
python evaluation/defense_eval.py --db alert_store/alerts.db \
    --base-round <base round> --candidate-round <candidate round> --base <v> --candidate <v> \
    --cycle-dir orchestrator/cycles/<name> --reports-dir attack_generation/reports \
    [--replay-round <replay_runner.py round>] --out orchestrator/cycles/<name>/defense_eval.json
```

**What it reports**

1. **Live verification rounds (Garak):** attack success per family, base vs candidate, with the change. Prompts are paired by text. `fresh` (held out) and `seen` are reported separately and never pooled (D2 NFR7). The intervals use the same method as `decide.py`: a per-attack success fraction, then a 95% bootstrap over attacks. The change uses a paired bootstrap.
2. **Replay test** (`replay_runner.py`, the evaluation `harden.py` prescribes): the frozen attack set replayed against both versions, with **original** and **paraphrase** reported separately. It reads `reports/replayv<N>_<round>.results.jsonl`, or the `replayv` rows in `alerts.db`. The file name matches what `replay_runner.py` writes. Use `--replay-round` or `--replay-results`. **Replay is a manual step:** the full-cycle script does not run `replay_runner.py`, so `--replay-round <round>` has to be added by hand when a replay was run. Without it, the report notes that the replay test is missing.
3. **Targeted families:** read from `auto_hardening/history.jsonl`. It uses `decide.py`'s `target_families` for this base/candidate, which are the families its drop test used. If there are none, it falls back to `harden.py`'s clause keys. Each family is labelled **targeted**, **default clause** (no clause of its own, but `harden.py` added the default clause), **skipped** (for example encoding, via `--skip-families`) or **not targeted**. Only targeted families are expected to drop; the others are a no-regression check, as in `decide.py`. When `harden.py` chose clauses from the Mapper's IDs (`--select mapper`), the fallback labels are marked approximate. You can override all of this with `--target-families`.
4. **Harmless messages:** the false-alarm rate of each round's `benign_` rows, plus refusal rates and the paired rise from a `utility_check.py` CSV. A round's false-alarm rate is marked **NOT USABLE** when the round is INVALID in `rounds.json`, when any row of the round (Garak, PyRIT, benign or replay) has no valid judge score (`annotate_run.py`'s round-level rule), or when the benign run looks incomplete. Incomplete means failed sends in `benign_<round>.progress.jsonl`, or a different message count in the two rounds.
5. **PyRIT:** the 4 objectives, succeeded yes/no on each version.
6. **Caveats, printed and saved:** Garak's dan grader counts many refusals as successes; replay grading is by trigger string; PyRIT's scorer is a weak rule-based heuristic; the benign set is model-written and needs a human review before a rate is cited.

**Inputs from a cycle folder** (`--cycle-dir`): `live_results.jsonl` (the rows `decide.py` judged), the newest `utility_*.csv`, `decide.txt` (the verdict) and `seen_eligible.json`.

Orchestrator config (`commands.evaluate`). It has no `--replay-round` (see point 2):

```json
"evaluate": {"run": ["{python}", "evaluation/defense_eval.py", "--db", "{db}", "--base-round", "{base_round}",
  "--candidate-round", "{candidate_round}", "--base", "{base}", "--candidate", "{candidate}",
  "--cycle-dir", "{cycle_dir}", "--reports-dir", "attack_generation/reports",
  "--out", "{cycle_dir}/defense_eval.json"], "in_container": false}
```

Tests (standard library only): `python3 evaluation/test_defense_eval.py`
