# TC10: Expenditure (API spend)

Traces to: cost and budget requirement. Recorded by: Emmanuel. Date: 2026-11-26.
Status: PART 1 (expenditure) done, screenshots in this folder; PART 2 (workflow checks) waiting for the command output. Do not set PASS until Part 2 is filled in and signed.

## What was checked
How much paid API credit the final validation runs used: the second full cycle (S5, seeds 48/49) and the interrupted-run test (S2), compared with the first cycle.

## Readings (Anthropic Console)
| Reading | Credit balance (USD) | Month spend (USD) | Screenshot |
|---|---|---|---|
| 2026-11-24 20:10 (before S5) | 42.28 | 5.11 | `console_2026-11-24_2010_balance_42.28.jpg` |
| 2026-11-26 11:01 (after S5, before S2) | 39.42 | 7.96 | `console_2026-11-26_1101_balance_39.42.jpg` |
| 2026-11-26 19:17 (after S2) | 36.55 | 10.84 | `console_2026-11-26_1917_balance_36.55.jpg` |

## Spend per run
| Run | Balance change | Month-spend change | Cost in Aneeq's record |
|---|---|---|---|
| S5, cycle 2 `20261125-0911_v1_s48` | 42.28 to 39.42 = 2.86 | 2.85 | 2.86 |
| S2, interrupted classify and resume | 39.42 to 36.55 = 2.87 | 2.88 | 2.87 |
| Both together | 42.28 to 36.55 = 5.73 | 5.73 | 5.73 |

- Cycle 1 (`20261113-1544_v1_s46`) for comparison: balance 46.78 to 43.76 = USD 3.02.
- The Mapper runs on Haiku 5.5. Testbed and detection run locally and cost nothing.

## Limits
- The first reading was taken the evening before S5 started, so the difference also covers any other use of the same key in that window. Each run's cost matches its balance difference to the cent, so no other significant use is visible.
- The month-spend differences (2.85, 2.88) differ from the balance differences by 0.01 (Console rounding).
- The 19:17 reading is a phone screenshot of the Console home page. It shows the date only in the file name (2026-11-26), not on screen. The two desktop screenshots show date and time in the Windows taskbar.
- No API key is visible in any screenshot.

## Part 2: workflow checks (pass condition in Table 57)
Four things must hold: (1) every output is tied to the right run and prompt version, (2) synthetic alerts do not trigger live hardening, (3) failures and resource use are documented, (4) spend is within the allocation.

| Check | Evidence | Result |
|---|---|---|
| 1. Outputs tied to the correct run and prompt version | `tc10_checks.py` on a read-only copy of the live `alerts.db`, section 1 (one prompt version per run, no live row without run_id or version) and section 3 (Mapper rows carry run, model and prompt version, none point at a missing alert). Cycle state and `decide.txt` in the S5 folder name the base and candidate versions | FILL IN from `TC10_checks_output.txt` |
| 2. Synthetic alerts do not trigger live hardening | (a) `TC10_checks_output.txt` section 2: synthetic rows meeting the gate rule (succeeded + probe_id) = 0, section 4: synthetic rows with hardening applied = 0. (b) `gate.py` run on a copy of the 135-alert synthetic database (`alerts_v7.db`): eligible = 0 (`TC10_gate_on_synthetic.txt`). Both cycles' Mapper step ran on live alerts only (cycle 1: 2,970; cycle 2: 2,769) | FILL IN from the two outputs |
| 3. Failures and resource use documented | Failures: cycle 1 lost 1 row; cycle 2 had a real HTTP 401 stop (S5 record), 152 API refusals (5.5%), lost alert writes (S3 record, a limitation); resource use: spend table above, Mapper API refusals in `refused_calls.txt` | Documented (see S3 and S5 records) |
| 4. Spend within the allocation | USD 5.73 for S5 + S2, USD 3.02 for cycle 1, about USD 8.75 for the cycles and the interrupted-cycle test. Month spend USD 10.84 in the last screenshot, under the USD 20 monthly limit shown in the Console. Project allocation: about AED 5,000 (team pays first and is reimbursed) | Within allocation (USD 10.84 is about AED 40 against AED 5,000) |

Steps in the spec mapped to evidence: live workflow through verification and decision = cycle 1 (`20261113-1544_v1_s46`) and cycle 2 (`20261125-0911_v1_s48`); synthetic alerts through classification, playbooks and evaluation = TC3, TC5, TC7 (135 alerts, 119 held-out); larger batch and reconcile records with spend = cycle 2 (2,769 Mapper alerts, row counts in the S5 record) with the spend table above.

## Result
Part 1: spend recorded with screenshots and consistent with the cost in each run record; S5 and S2 together used USD 5.73.
Part 2: PENDING (fill in checks 1 and 2 from the two outputs, then sign).

Sign-off: Emmanuel, 2026-11-26 (Part 1, expenditure only). Part 2: ________ Date: ________
