# TC10: Expenditure (API spend)

Traces to: cost and budget requirement. Recorded by: Emmanuel. Date: 2026-11-26.
Status: figures recorded from the Anthropic Console, screenshots in this folder. Signed by Emmanuel 2026-11-26.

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

## Result
Spend recorded with screenshots and consistent with the cost in each run record. S5 and S2 together used USD 5.73.

Sign-off: Emmanuel, 2026-11-26
