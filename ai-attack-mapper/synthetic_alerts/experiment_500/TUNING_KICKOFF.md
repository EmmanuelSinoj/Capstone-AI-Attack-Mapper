# exp500 tuning: kickoff (new chat, AI Attack Mapper project)

Read first: the project's latest context summary, `AI_Attack_Mapper_Prompt_v1.md`, and `ai-attack-mapper/synthetic_alerts/experiment_500/HANDOFF.md` (branch `experiment-500-reporting`, commit 0f2601a).

## Goal
Tune the Mapper prompt on the new 300 model-written synthetic alerts to (1) keep category accuracy no worse than frozen v6 and (2) improve framework mapping: ATLAS exact first-ID (v6: 39.0% on the 119), and hold or improve ATT&CK any-match (66.2%) and OWASP (87.0%). An earlier unofficial v7 raised ATLAS to 45.8% but ATT&CK fell to 56.9%: do not repeat that trade.

## Data and rules
- Locked split (seed 20261113): 150 dev, 150 test. Files: `split_dev_alerts.jsonl`, `split_test_alerts.jsonl`, `split_lock_exp500.json` (hashes inside; verify before the first run).
- Tune on dev only. Do NOT open the test half's answer key or source notes until the final run.
- Answer keys are git-ignored and must never be committed. Keys are analyst/agent selections, not official labels: say so in every report.
- Model: Claude Haiku 5.5 only. Max 4 tuning rounds. Name prompts `exp500-p1`, `exp500-p2`, ...
- Round 0 = frozen v6 on the dev half (baseline). Do not edit v6.
- Approval gate: before EVERY API run, state the prompt name, the alert set, the number of calls and an estimated cost, and wait for my "go". Set a spend cap from the Nov 8 pilot cost.
- Final: one run of the chosen prompt on the test half, plus one read-only run on the 119 held-out. No tuning after seeing either.

## Success criteria (decided before tuning)
Category accuracy on test half and on the 119 is no worse than v6. ATLAS exact improves over 39.0% on the 119. ATT&CK and OWASP hold or improve. If the criteria are not met, report v6 stays and why.

## Per-round report (short)
Prompt name and one-line change; dev category / ATLAS exact / ATLAS any / ATT&CK / OWASP vs Round 0; the 5 biggest errors by pattern (no answer-key text for the test half); cost; next change proposed.

## Settled (do not re-propose)
Prompt-based classification only (no ML classifier), SQLite, Claude Sonnet 5.5/Haiku 5.5 as already decided, taxonomy A/B/C/D (E not used in exp500), the boundary rules recorded in HANDOFF.md.

## Model for this chat
Use Fable 5.1 (not 5.2: it does not exist) until its limit, then Opus. Copy `private_answer_key_backup/` outside the repo first.
