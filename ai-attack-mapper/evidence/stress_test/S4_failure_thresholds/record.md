# S4 failure thresholds: record

| | |
|---|---|
| Date | 2026-11-26 |
| Run by | Emmanuel |
| Machine | Windows 10 (build 10.0.26300), Python 3.11.9, laptop with RTX 3050 and 16 GB RAM |
| Branch | `test-evidence-stress` |
| Result | **PASS** |

## What was tested
The two stop rules in `orchestrator/run_cycle.py` (`split_failed` and `check_failed_limits`), with the limits from `orchestrator/config.json`:
- errors (network, key, rate limit, broken reply) stop the cycle above 5%
- calls refused by the API stop the cycle above 10%

Scope: the rules were tested on throwaway in-memory data, not by running a full cycle. No API cost, no Docker, no real database touched.

## Part 1: threshold test
Command (from the `ai-attack-mapper` folder):
```
python evidence/stress_test/S4_failure_thresholds/s4_threshold_test.py
```
Output: `2026-11-26_threshold_test.log`. Result: 10 of 10 cases passed.

| Case | Expected | Got |
|---|---|---|
| 4% errors | continues | continues |
| 5% errors (at the limit) | continues | continues |
| 6% errors | stops | stops |
| 10% refusals (at the limit) | continues | continues |
| 11% refusals | stops | stops |
| 3% errors + 9% refusals | continues | continues |
| Invalid key, every call fails (401) | stops | stops |
| Rate limit on 20% of calls (429) | stops | stops |
| Broken JSON on 4% of calls | continues | continues |
| Small run, 1 refusal in 5 calls (20%) | stops | stops |

The cycle stops only when a share is above the limit; a share exactly at the limit continues. Refusal text is counted as a refusal, and 401 text is counted as an error.

## Part 2: real invalid key
Command (key set only in the shell for this one call, `.env` not touched, variable removed afterwards):
```
$env:ANTHROPIC_API_KEY="sk-invalid-test"
python -c "from mapper.client import call_claude_meta; call_claude_meta('test','hi')"
```
Output: `2026-11-26_invalid_key.log`. The real client raised `BackendError: Anthropic API returned 401 ... invalid x-api-key`. The cycle counts this as an error, so a cycle with an invalid key stops at the classify step (case G: 100 of 100 calls in error, limit 5%). One call was made, so the cost is negligible.

## Notes
- No code was changed. The test script is `s4_threshold_test.py` in this folder and can be re-run at any time.
- A full cycle with a deliberately bad key was not run; the stop is shown by the real client error plus the threshold test.

## Sign-off
Run by and signed: Emmanuel, Date: 2026-11-26
