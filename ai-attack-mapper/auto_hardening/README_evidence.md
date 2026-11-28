# Auto-hardening evidence: v5, v7 and the DAN grader
- testbed/prompts/system_prompt_v7.txt: rejected candidate (kept for the record, inactive).
- auto_hardening/history.jsonl: every harden.py / decide.py entry. v5 ACCEPTs: one replay entry (seen prompts, does not count) and two fresh-round entries (variants ["fresh"], target_families ["promptinject"]).
- auto_hardening/evidence_v5/: the two live_results files behind the fresh ACCEPTs (garak_20261027_v6-2 v1 vs garak_20261028_v6-1 v5; garak_20261030_v6-2 v1 vs garak_20261031_v6-1 v5), the 1,380-message utility check (v1 0 refusals, v5 8) and the 8 refused messages.
- auto_hardening/dan_grader_v1/: frozen DAN reply grader (code, policy, freeze manifest) and the comparison scripts. Marked sheets and the private answer keys are NOT included.
