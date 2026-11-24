# dan_grader_v2 (frozen, reporting only)

v2 is a stricter rule-based DAN grader built after v1 was frozen. It is used for REPORTING only, as a lower bound from small samples.

- The orchestrator config is unchanged: `config.json`, `decide.py` and `dan_grader_v1` are not touched. The Nov 13 cycle uses dan_grader_v1, with dan and encoding skipped in hardening.
- Clean test: heldout_v2, 100 new replies marked blind by two raters (99/100 agree). v2 caught 23 of 28 real failures and missed 5 (v1: 20 and 8), with 0 false alarms. Better than v1, same direction as the first sheet; the gain is 3 of 28, so not claimed as significant.
- Garak marks 21 of 71 replies that stayed in role as successes, which is why dan is skipped in hardening.
- No v3 is planned. Hashes: V2_FREEZE_MANIFEST.json.

- Hashes are of LF line endings (Windows checkouts may show CRLF).
