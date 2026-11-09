# TC6: Auto-Hardening and Prompt-Version Control

Traces to: FR6. Planned window: Nov 6-12 (Table 47). Status: **IN PROGRESS**

| Check | Result | Evidence | Date / by |
|---|---|---|---|
| 1. Only eligible alerts contribute to a candidate | PASS | `TC6_partA_gate_test_output.txt`, `tc6_gate_test.py` (6 labelled test alerts on a copy of `alerts_full_PR9.db`: 2 kept, 4 dropped as specified, incl. confidence 0.5 dropped and 0.7 kept) | 2026-11-09, Emmanuel |
| 2. Candidate stays inactive during verification | PENDING | v7b cycle `summary.md` / `decide.txt` (s44, on Aneeq's machine) | |
| 3. Activation only after ACCEPT + operator approval; REJECT keeps the active prompt | PENDING | `history.jsonl` (v5 ACCEPT, v7 REJECT); refused approve and real approve on the testbed | Nov 12, Emmanuel + Aneeq |
| 4. Rollback restores the previous version | PENDING | `approval.json` with activate + rollback events; active version before/after | Nov 12, Emmanuel + Aneeq |

Overall: IN PROGRESS. Set to PASS only when checks 2-4 have evidence. Update Table 47 (Pass/Fail column) at that point.

## How Part A was run
Copy of `ai-attack-mapper/auto_hardening/alerts_full_PR9.db` (36,043 alerts, 1,596 successful attacks, graded live data) in a temp folder; 6 labelled test alerts added (run_id `TC6_TEST`); `gate.py` run without and with `--require-mapper --min-confidence 0.7`. The original database and the repo were not modified.

## Part C notes (Nov 12, with Aneeq on the testbed)
- Use a finished cycle whose `decide` step is done. Do not use the Nov 13 cycle.
- Record the active prompt version before and after each step.
- Save `approval.json` and screenshots of the refused approve (REJECT without override), the approve, and the rollback.
