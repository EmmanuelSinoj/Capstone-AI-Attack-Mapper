# TC10: Expenditure (API spend)

Traces to: cost and budget requirement. Recorded by: Emmanuel. Date: 2026-11-26.
Status: figures recorded from the Anthropic Console. Signed by Emmanuel 2026-11-26.

## What was checked
How much paid API credit the second full cycle (S5, seeds 48/49) used, compared with the first cycle.

## Readings
| Reading | Credit balance (USD) | Month spend (USD) |
|---|---|---|
| Console, 2026-11-24 20:10 (before S5) | 42.28 | 5.11 |
| Console, 2026-11-26 11:01 (after S5) | 39.42 | 7.96 |
| Difference | 2.86 | 2.85 |

- Cycle 2 (S5, `20261125-0911_v1_s48`) cost per Aneeq's S5 record: USD 2.86. It matches the balance difference.
- Cycle 1 (`20261113-1544_v1_s46`) for comparison: balance 46.78 to 43.76 (USD 3.02).
- Both cycles together: about USD 5.88 of API credit. The Mapper runs on Haiku 5.5; testbed and detection run locally and cost nothing.

## Limits
- The "before" reading was taken the evening before S5 started (2026-11-25 05:11 UTC), so the difference also covers any other use of the same key in that window. The S5 cost matches the difference to the cent, so no other significant use is visible.
- The month-spend difference (2.85) is 0.01 below the balance difference (rounding in the Console).
- Screenshots of the two Console readings are not in this folder yet. To add before the final tag (check that no key is visible).

## Result
Spend recorded and consistent with the S5 cost.

Sign-off: Emmanuel, 2026-11-26
