# Dataset expansion: evidence and group review

The proposed dataset has 200 records, 50 per category, including the unchanged
original 40. This is evaluation/research material and must stay outside anything
supplied to the Mapper as alert input.

## Review files

- [alerts_for_review.md](alerts_for_review.md): all 200 narratives, sources and outcomes.
- [evidence_inventory.csv](evidence_inventory.csv) / [JSON](evidence_inventory.json):
  the additions with exact source files/pages, mechanism, target, objective, evidence
  type, result, uncertainty and retention rationale.
- [semantic_uniqueness_review.csv](semantic_uniqueness_review.csv): each addition's
  closest comparisons against the original alerts and expanded selection.
- [human_review_checklist.csv](human_review_checklist.csv): blank names, verdicts,
  notes and dispute-resolution fields. No human sign-off has been entered.
- [framework_mapping_review.csv](framework_mapping_review.csv) and
  [FRAMEWORK_NOTES.md](FRAMEWORK_NOTES.md): mapping qualifications and version handling.
- [excluded_or_held_candidates.csv](excluded_or_held_candidates.csv),
  [mitre_case_audit.csv](mitre_case_audit.csv) and
  [original_43_crosswalk.csv](original_43_crosswalk.csv): separate decision ledgers;
  overlapping counts must not be added as extra alerts or independent rejections.
- [verified_corpus_bibliography.csv](verified_corpus_bibliography.csv),
  [corpus_inventory_226.csv](corpus_inventory_226.csv) and
  [multiple_scenario_papers.csv](multiple_scenario_papers.csv): sources and coverage.
- [source_groups.csv](source_groups.csv): common-source groups for evaluation planning.
- [baseline_40_manifest.json](baseline_40_manifest.json): preservation checks.
- [source_versions.json](source_versions.json), [summary.json](summary.json) and
  [delivery_validation.json](delivery_validation.json): provenance and earlier delivery checks.

No PDFs, downloaded framework bundles, local databases, credentials or existing
model results are included in this change. Sources are linked for verification.
The corpus inventory omits machine-specific local paths.

## Suggested two-person review

1. **Source reviewer:** compare every new narrative and outcome with its cited
   pages/advisory. Check prerequisites, evidence type and measured results. Generated
   artifacts, proposed impacts and aggregate success statistics must not become
   fabricated successful intrusions.
2. **Mechanism/mapping reviewer:** compare each case against its closest overlaps
   and the full selection. Check taxonomy boundaries and framework fit. A different
   payload, model, victim product or CVE name alone is insufficient.
3. Both reviewers resolve disputed cases and inspect the highest-overlap chains.
   Record `retain`, `revise`, `merge` or `exclude`, with a source/page and reason.
   Fill names only after real review; an empty checklist is not approval.

Prioritize the 19 P209/LLM-CVX entries, aggregate-success P175 benchmarks, shared
source families, three prototype/hypothetical cases, closest-overlap comparisons
and blank/post-baseline framework entries. Unknown outcomes are permitted when
the mechanism is supported and the unknown status stays explicit.

## Scope and limits

New primary support: 30 ATLAS cases, one ATT&CK campaign, 84 corpus-derived
scenarios from 42 papers, and 45 external primary reports/disclosures. A paper
can describe materially different attack paths; those records are not necessarily
statistically independent samples.

The 226-PDF corpus was locally accessed/text-extracted and abstract/front-matter
screened. Recorded relevant-content reviews or spot-checks cover 82 papers;
144 retained papers still lack a recorded technical examination. Eight earlier
triage exclusions have backups. No full 226-paper technical review is claimed.
Author lists/front matter were checked for the 42 contributing papers. The supplied
P150 copy has no identified date/DOI and leaves those fields blank.

The drafting agent completed source and mechanism review; independent group review
is pending. This PR does not reset historical pilot results, alter the frozen
prompt/model, select a new split or run a classifier. Agree the expanded protocol
before reporting new benchmark results.

## Trim to 151 alerts (Nov 3, 2026)

After review the set was cut from 200 to **151** (A 31, B 40, C 40, D 40). The original 40 are unchanged.

- **Near-duplicates:** at most 3 alerts per source paper. This removed 16 from P209 (LLM-CVX), 3 from P208 (IoT worm) and 7 from P175 (runc), which were close copies of each other and would inflate Mapper accuracy.
- **Balance:** B, C and D were trimmed to 40 each. Removed first: alerts with answer-hinting words (poisoning, jailbreak, MITRE), second scenarios from the same paper, and unspecified or hypothetical outcomes. Category A stays at 31.
- **Reworded:** NEW-A010 ("role-play jailbreaks" became "role-play tricks").
- Every removal and its reason is listed in `trim_log_151.csv`. `summary.json`, `review_log.csv`, `human_review_checklist.csv` and the loader tests are updated. The other inventory files in this folder still describe the 200-alert candidate set.
