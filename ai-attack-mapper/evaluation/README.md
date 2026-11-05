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
| `--split` | `all` (default): dev and held-out each separately, plus combined. `dev` or `heldout`: that split only |
| `--out` | output path without extension |

**Outputs**

- `<out>.json`: everything below, per split, plus the misclassified alerts.
- `<out>_confusion.csv`: confusion matrix per split. Rows are the true category A–D; columns are the predicted category A–E or "no answer".
- `<out>_per_category.csv`: precision, recall, F1 and support per category, plus macro and weighted averages.
- A printed summary.

**What it reports, per split.** Dev and held-out are always separate, as D2 US9 requires, because the prompt was tuned on dev. Alerts that have no split yet, such as alerts newly added to the dataset, are reported as `unsplit`. `all` combines every split present.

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

## 7.2 Defensive Effectiveness Harness

Not built yet (due Nov 11).
