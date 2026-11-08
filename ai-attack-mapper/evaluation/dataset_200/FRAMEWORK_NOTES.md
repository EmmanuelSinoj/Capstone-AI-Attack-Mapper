# Framework coverage and answer-key choices

Both keys contain 135 records and preserve the original 40 answer objects. The
alert file, loader, database schema and category labels are identical whichever
key is selected. Do not load both as separate datasets.

| Answer key in `evaluation/` | Intended use |
|---|---|
| `ground_truth_final.json` | Complete research selection, including new ATLAS 2026.10 mappings |
| `ground_truth_atlas_2026_09_id_compatible.json` | Existing Mapper catalog; withholds two unsupported new ATLAS IDs |

Use the compatible key with the checked-in catalog: ATLAS 2026.09, ATT&CK 20.0
and OWASP LLM 2026. This avoids changing the frozen Mapper prompt or runtime
catalog in the dataset PR. A catalog/evaluation-protocol update can be reviewed
separately. Existing aliases are handled by `mapper/framework_reference.py`.

## One deliberately unasserted ATLAS mapping

| Alert | Mechanism | OWASP mapping |
|---|---|---|
| NEW-C015 | Retrieval-database membership inference | LLM02 |

It also has no asserted ATT&CK mapping. Category, sub-cluster, phase and
supported OWASP answers remain usable. Retrieval-database membership is not
model-training membership. No exact ATLAS match was forced where the reviewed
evidence did not justify one; reviewers can propose a supported mapping.

The compatible key originally withheld `AML.T0137.000` (NEW-B040) and
`AML.T0139` (NEW-C034), since the existing catalog lacks them. Both alerts were
removed in the 151 trim, so the two keys are now identical, with **one blank ATLAS
answer in each**. This concerns one
framework's scoring, not exclusion of alerts.

## Existing scoring behavior

`mapper.pilot.score_runs()` skips a framework's precision/recall, any-match and
primary-match comparison when the alert has no gold IDs for that framework.
It still scores category and other populated frameworks. No pilot scorer change
is needed. The malformed/unresolved-ID diagnostic separately checks emitted IDs.

Use `mapper.pilot` for stored synthetic alerts. `mapper.evaluate` defaults to
four separate hand-written examples and is not the 135-record loader/pilot;
its empty-framework precision policy differs.

The key loader skips existing rows by default. Switching key versions in an
already loaded database requires an explicit overwrite or a fresh experiment
database. Prefer separate databases when comparing variants. Do not overwrite
historical pilot keys/splits merely to silence a version mismatch.

Seven inherited entries were flagged against newer snapshots in
[inherited_baseline_version_notes.json](inherited_baseline_version_notes.json).
They remain unchanged; consider existing catalog aliases before treating them
as errors. Older and newer technique definitions are not asserted identical.
