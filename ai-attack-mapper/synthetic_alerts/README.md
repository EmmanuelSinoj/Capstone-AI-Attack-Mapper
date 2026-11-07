# Synthetic alerts (135)

135 source-backed synthetic alerts: **A 29, B 40, C 28, D 38**. The original
40 records are unchanged and remain first; 95 are appended (trimmed from a 200-record
candidate set; see `evaluation/dataset_200/trim_log_151.csv`). The additions are
ready for group review. NEW-A016, NEW-A017 and NEW-D016 were removed after the PR #20 review because their outputs were identical to NEW-A015 and NEW-D015 (see the trim log). On Nov 7 a further 13 were removed after Gladwin's review (see `evaluation/dataset_200/review_removals_nov07.csv`) and four were reworded (NEW-C009, D011, D012, D036). Separate human review is not yet recorded for the A and B additions.

## Files and separation

- `synthetic_alerts/alerts_final.jsonl`: narratives in the existing schema.
  Classifier/detector result fields remain NULL for the additions; only the
  ground-truth category is supplied as evaluation metadata.
- `evaluation/ground_truth_final.json`: 135 aligned answers, with the original
  40 answer objects unchanged. New mappings use ATLAS 2026.10, ATT&CK 20.0 and
  the project's OWASP LLM 2026 vocabulary.
- `evaluation/ground_truth_atlas_2026_09_id_compatible.json`: the same answers,
  kept for the existing Mapper catalog. After the trim it is identical to the complete key.
  Five ATLAS entries (NEW-C015, C029, C030, C031, C032) have no asserted match in either key. Other labels
  and supported mappings remain available for these alerts.
- `evaluation/review_log.csv`: original review rows, followed by 108 attributed
  same-agent review rows. No group member's approval is implied.
- [evaluation/dataset_200/](../evaluation/dataset_200/README.md): readable alerts,
  exact source/page evidence, duplicate comparisons, exclusions and a blank
  two-person review checklist. This material contains answer information.

Keep `evaluation/` outside Mapper mounts. Use the `mapper_input` database view,
which exposes only `id`, `source`, `input` and `output`.

## Loading: existing scripts, unchanged

Run from `ai-attack-mapper/` in the project's Python environment:

```bash
python synthetic_alerts/load_alerts.py --db alert_store/alerts.db --schema alert_store/schema.sql
python alert_store/load_answer_key.py evaluation/ground_truth_atlas_2026_09_id_compatible.json --db alert_store/alerts.db
```

The compatible key is recommended with the checked-in ATLAS 2026.09 catalog and
frozen Mapper prompt. To load the complete 2026.10 research mappings instead,
use `evaluation/ground_truth_final.json` in the second command. Both use the
same loader and source-reference joins. Read the
[framework notes](../evaluation/dataset_200/FRAMEWORK_NOTES.md) before scoring.

On a fresh database these load 135 alerts and 135 keys. On a database containing
the original 40 they add 95 and skip existing rows. Repeating them does not
duplicate records or replace classifications, keys or splits. Choosing a different
key later does not update existing answers unless `--overwrite` is used; prefer
a separate experiment database when comparing key versions.

Loading does **not** assign splits. Existing assignments and the held-out lock
are preserved; appended answers initially have no split (the evaluation harness
reports them as "unsplit").

**Splits for the 95 added alerts:** all 95 are set to `heldout`, because none of
them was used to tune the frozen prompt. Do this on a copy of the existing
`alerts.db`, after loading:

```sql
UPDATE answer_key SET split='heldout' WHERE split IS NULL;
```

It should change exactly 95 rows. The headline accuracy set is then 119 alerts
(24 original held-out + 95 new); the 16 original dev alerts are reported
separately. Do **not** run `alert_store/assign_split.py` on the existing database:
it redraws the dev/held-out split of the original 40 alerts. Do not force-redraw
the old evaluation. The splitter is category-stratified, not source-group-aware;
consult `evaluation/dataset_200/source_groups.csv` if a different protocol is
ever agreed.

## Evidence and review

The 108 additions have 27 ATLAS case sources, 42 scenarios from 36 corpus papers
and 39 primary external-report/disclosure scenarios, with at most 3 alerts per paper. Different
payloads, model names or paper titles alone were not accepted as independence;
closest overlaps and exclusions are recorded per candidate.

New outcome counts: 81 confirmed bounded results, 10 partial/mixed, one unsuccessful,
three hypothetical/prototype and 13 unspecified. A confirmed result can be generated
code or a simulated action rather than an observed production compromise. Alerts based on aggregate paper results (for example LLM-CVX) have unspecified
individual success because the paper gives no per-case traces.

The original 40 retain their existing authorship and review provenance. The 108
additions received same-agent source, taxonomy and mechanism review. Group reviewers
should record their actual names, verdicts and evidence notes in the checklist
before treating the set as independently validated.

## Offline verification

With the existing Mapper dependencies installed, no model or API key is needed:

```bash
python -m unittest discover -s synthetic_alerts -p test_dataset_loading.py -v
```

Checks cover baseline preservation, fresh/incremental loading, idempotence, existing
split/classification preservation, framework-specific scoring with blank ATLAS
answers, and the alternate key's compatibility with the existing catalog.
