# Architecture

This is the developer-facing summary of the design in Figure 1 of the
report. The report has the full diagrams.

## Two entry paths, one shared schema

**Live attack path.** Garak and PyRIT send known and adaptive
prompt-injection and jailbreak payloads to the self-hosted `testbed`
service (Llama 3 through Ollama). Every interaction is logged and
checked by detection (heuristic rules plus the Prompt-Guard-86M judge),
on both the input and the output. Flagged interactions are stored as
alerts.

**Synthetic alert path.** The other four taxonomy categories (poisoning,
extraction, supply-chain compromise and agentic threats) cannot be shown
safely against a hosted model. They are represented by 135 synthetic
alerts drawn from MITRE ATLAS case studies and the team's literature
corpus, reviewed against their sources before they enter the store.

Both paths write to the same `alerts` table (`alert_store/schema.sql`),
so the Mapper treats live and synthetic alerts the same way.

## Classification and response

The **Mapper** (`mapper/`) assigns every alert a category, a lifecycle
phase and IDs in all three frameworks (MITRE ATT&CK, MITRE ATLAS and the
OWASP LLM Top 10), using a frozen prompt (v6) and no fine-tuning. The
production model and the model-selection pilot are described in
`mapper/README.md`.

**Auto-hardening** applies to live prompt-injection attacks only. A
successful attack that the Mapper classes as Category B with a
confidence of at least 0.7 can start it. The result is a candidate
system prompt that is stored inactive, verified against fresh attacks
and a harmless-message check, and given a verdict (ACCEPT, REJECT or
INCONCLUSIVE). A human must approve a candidate before it is activated,
and it can be rolled back. System prompts are versioned in
`testbed/prompts/`. The steps are chained by `orchestrator/run_cycle.py`
(15 steps).

Every classified alert also gets **recommendations**: defence advice
built from the team's controls crosswalk. The report calls this output
recommendations. The code, dashboard and file names keep the older
word "playbook" (`playbook_generation/`). Nothing it produces is
executed automatically.

## Evaluation

Classification accuracy is scored against the answer key with precision,
recall and a confusion matrix. Defensive effectiveness is measured by
attack-success rates before and after hardening. See
`evaluation/README.md`. Test records are in `evaluation/test_evidence/`
(test cases) and `evidence/stress_test/` (stress tests).
