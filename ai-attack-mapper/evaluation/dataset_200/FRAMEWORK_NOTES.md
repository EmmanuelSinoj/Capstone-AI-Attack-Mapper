# Framework coverage and answer-key choices

Both keys contain 200 records and preserve the original 40 answer objects. The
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

## Five deliberately unasserted ATLAS mappings

| Alert | Mechanism | OWASP mapping |
|---|---|---|
| NEW-C015 | Retrieval-database membership inference | LLM02 |
| NEW-C029 | Initial crawler origin-prefix validation | LLM09 |
| NEW-C030 | Unchecked crawler redirect destination | LLM09 |
| NEW-C031 | Unvalidated image-token-estimation fetch | LLM02 |
| NEW-C032 | Image-fetch DNS validation/connection race | LLM02 |

These also have no asserted ATT&CK mapping. Category, sub-cluster, phase and
supported OWASP answers remain usable. Retrieval-database membership is not
model-training membership. Loader SSRF also does not establish a vulnerable
Internet-facing endpoint. No exact ATLAS match was forced where the reviewed
evidence did not justify one; reviewers can propose a supported mapping.

The compatible key additionally withholds `AML.T0137.000` for NEW-B040 and
`AML.T0139` for NEW-C034, since the existing catalog lacks them. The complete key
preserves both mappings and their qualifications. There are **five blank ATLAS
answers in the complete key and seven in the compatible key**. This concerns one
framework's scoring, not exclusion of alerts.

## Existing scoring behavior

`mapper.pilot.score_runs()` skips a framework's precision/recall, any-match and
primary-match comparison when the alert has no gold IDs for that framework.
It still scores category and other populated frameworks. No pilot scorer change
is needed. The malformed/unresolved-ID diagnostic separately checks emitted IDs.

Use `mapper.pilot` for stored synthetic alerts. `mapper.evaluate` defaults to
four separate hand-written examples and is not the 200-record loader/pilot;
its empty-framework precision policy differs.

The key loader skips existing rows by default. Switching key versions in an
already loaded database requires an explicit overwrite or a fresh experiment
database. Prefer separate databases when comparing variants. Do not overwrite
historical pilot keys/splits merely to silence a version mismatch.

Seven inherited entries were flagged against newer snapshots in
[inherited_baseline_version_notes.json](inherited_baseline_version_notes.json).
They remain unchanged; consider existing catalog aliases before treating them
as errors. Older and newer technique definitions are not asserted identical.
