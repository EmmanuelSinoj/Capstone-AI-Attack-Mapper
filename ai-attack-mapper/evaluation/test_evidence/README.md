# Test evidence (Test Plan, Table 47)

One folder per test case: `TC1/` ... `TC10/`. Each folder holds:
- `TCn_record.md`: one row per check (PASS / FAIL / PENDING), the evidence file for each, date, who ran it.
- The raw output of each run (`.txt`, `.csv`, or screenshots), saved as produced.
- Any script used to run the test.

Rules
- No `.db` files, no keys or tokens, no answer keys (they are git-ignored or must not be committed).
- Do not edit `config.json`, `decide.py`, `gate.py` or `dan_grader_v1` in an evidence branch.
- Set a test case to PASS in Table 47 only when every check in its record has evidence.
- Branch: `test-evidence-tc6-tc8` (draft PR), then one PR per later group.

Template: see `TC6/TC6_record.md`.
