# Dataset expansion: evidence and group review

> **Final set: 135 alerts** (A 29, B 40, C 28, D 38), after the Nov 7 review removals at the end of this file. The sections before that describe the 151-alert stage. See `synthetic_alerts/README.md` for the final set. This folder keeps the working records from the 200-candidate stage; no independent group review is recorded.

The dataset has 151 records (A 31, B 40, C 40, D 40), including the unchanged
original 40. It was trimmed from a 200-record candidate set (see the last section). This is evaluation/research material and must stay outside anything
supplied to the Mapper as alert input.

## Review files

- [alerts_for_review.md](alerts_for_review.md): all 151 narratives, sources and outcomes.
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

Prioritize aggregate-success benchmarks, shared source families, the
prototype/hypothetical cases, closest-overlap comparisons
and blank/post-baseline framework entries. Unknown outcomes are permitted when
the mechanism is supported and the unknown status stays explicit.

## Scope and limits

New primary support (95 alerts): 27 ATLAS cases, 41 corpus-derived
scenarios from 35 papers, and 27 external primary reports/disclosures. A paper
can describe materially different attack paths; those records are not necessarily
statistically independent samples.

The 226-PDF corpus was locally accessed/text-extracted and abstract/front-matter
screened. Recorded relevant-content reviews or spot-checks cover 82 papers;
144 retained papers still lack a recorded technical examination. Eight earlier
triage exclusions have backups. No full 226-paper technical review is claimed.
Author lists/front matter were checked for the contributing papers. The supplied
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
- Every removal and its reason is listed in `trim_log_151.csv`. `summary.json`, `review_log.csv`, `human_review_checklist.csv` and the loader tests are updated. The other inventory files in this folder (evidence, uniqueness, exclusions, source groups, bibliography) still list the 200-alert candidate set; use `alerts_for_review.md`, `summary.json` and `trim_log_151.csv` for the final 151.

## Known limits of the 151-alert set

- Review so far is same-agent only. No group member has signed off in `human_review_checklist.csv`.
- Case type: 104 of the 111 new alerts are Exercises (research or proof of concept); 7 are Incidents.
- Category B has one prompt-injection alert. Live prompt injection is covered by the live testbed alerts.
- One category C alert (NEW-C015) has no ATLAS answer on purpose: ATLAS has no matching technique (retrieval-database membership). The scorer skips ATLAS for it and still scores category and OWASP.
- Some alert texts use words such as "poisoned" or "backdoor" to describe the attack. Report accuracy with and without these alerts.

## Review removals (Nov 7, 2026): 148 to 135 alerts

After Gladwin's source and mapping review, 13 alerts were removed (A 29, B 40, C 28, D 38 remain): NEW-C019 (guardrail bypass, belongs in B), NEW-C029 to C032 and NEW-D038 (conventional SSRF or race-condition bugs), and NEW-C024 to C028, C033 and C043 (plain library or web bugs where no model or agent is manipulated). Reasons are in `review_removals_nov07.csv`. NEW-D036, D037 and D039 stay because each needs untrusted content to steer the agent. Four alerts were reworded: NEW-C009, D011, D012 and D036. `alerts_for_review.md`, `summary.json` and the inventory files still list the earlier sets. The headline accuracy set is the 24 original held-out plus the 95 new alerts (119); the 16 original dev alerts are reported separately.

