"""S4 failure thresholds: checks the real run_cycle.py stop rules on throwaway data.

Uses split_failed() and check_failed_limits() from orchestrator/run_cycle.py with the limits from config.json
(5% errors, 10% API refusals). No API call, no Docker, no real database: every case builds a tiny in-memory
SQLite table. Run from the ai-attack-mapper folder:

    python evidence/stress_test/S4_failure_thresholds/s4_threshold_test.py
"""
import datetime, json, pathlib, platform, sqlite3, sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "orchestrator"))
import run_cycle as rc

cfg = json.loads((ROOT / "orchestrator" / "config.json").read_text(encoding="utf-8"))
LIM_ERR, LIM_REF = cfg["max_failed_calls_pct"], cfg["max_refused_calls_pct"]

class FakeCycle:                      # check_failed_limits only reads cy.cfg
    def __init__(self): self.cfg = cfg

REFUSAL = "No text in Anthropic reply (stop_reason='refusal')"
AUTH    = "Anthropic API returned 401: invalid x-api-key"
RATE    = "Anthropic API returned 429: rate_limit_error"
BROKEN  = "Reply was not valid JSON"

def run_case(n, errors, refused, err_text=AUTH):
    """n calls; `errors` end in an error, `refused` are refused by the API, the rest are valid."""
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE mapper_results (id INTEGER PRIMARY KEY, run_id TEXT, alert_id INTEGER, valid_json INTEGER, error TEXT)")
    rows = []
    for k in range(n):
        if k < errors:               rows.append(("r1", k + 1, 0, err_text))
        elif k < errors + refused:   rows.append(("r1", k + 1, 0, REFUSAL))
        else:                        rows.append(("r1", k + 1, 1, None))
    con.executemany("INSERT INTO mapper_results (run_id, alert_id, valid_json, error) VALUES (?,?,?,?)", rows)
    ids = [r[1] for r in rows]
    good = {r[0] for r in con.execute("SELECT DISTINCT alert_id FROM mapper_results WHERE run_id='r1' AND valid_json=1")}
    refused_ids, error_ids = rc.split_failed(con, "r1", [x for x in ids if x not in good])
    try:
        rc.check_failed_limits(FakeCycle(), n, refused_ids, error_ids)
        return "continues", len(error_ids), len(refused_ids), ""
    except rc.StepFailed as e:
        return "STOPS", len(error_ids), len(refused_ids), str(e)

# (label, calls, errors, refused, error text, expected)
CASES = [
    ("A  4% errors (below limit)",                  100,  4,  0, AUTH,   "continues"),
    ("B  5% errors (exactly at limit)",             100,  5,  0, AUTH,   "continues"),
    ("C  6% errors (above limit)",                  100,  6,  0, AUTH,   "STOPS"),
    ("D  10% refusals (exactly at limit)",          100,  0, 10, AUTH,   "continues"),
    ("E  11% refusals (above limit)",               100,  0, 11, AUTH,   "STOPS"),
    ("F  3% errors + 9% refusals (both below)",     100,  3,  9, AUTH,   "continues"),
    ("G  invalid key: every call fails (401)",      100,100,  0, AUTH,   "STOPS"),
    ("H  rate limit on 20% of calls (429)",         100, 20,  0, RATE,   "STOPS"),
    ("I  broken JSON on 4% of calls",               100,  4,  0, BROKEN, "continues"),
    ("J  small run: 1 refusal in 5 calls (20%)",      5,  0,  1, AUTH,   "STOPS"),
]

lines = [f"S4 failure thresholds | {datetime.datetime.now():%Y-%m-%d %H:%M} | {platform.platform()} | Python {platform.python_version()}",
         f"limits from config.json: errors {LIM_ERR}%, API refusals {LIM_REF}%", ""]
bad = 0
for label, n, e, r, text, want in CASES:
    got, ne, nr, msg = run_case(n, e, r, text)
    ok = got == want
    bad += not ok
    lines.append(f"{'PASS' if ok else 'FAIL'}  {label}: expected {want}, got {got} (errors {ne}, refused {nr})")
    if msg: lines.append(f"      message: {msg[:160]}")
lines += ["", f"classification check: refusal text -> {'refused' if rc.REFUSAL_RE.search(REFUSAL) else 'ERROR'}, "
              f"401 text -> {'ERROR' if not rc.REFUSAL_RE.search(AUTH) else 'refused (wrong)'}",
          "", f"RESULT: {'ALL PASS' if not bad else str(bad) + ' FAILED'} ({len(CASES)} cases)"]
out = "\n".join(lines)
print(out)
pathlib.Path(__file__).with_name(f"{datetime.date.today()}_threshold_test.log").write_text(out + "\n", encoding="utf-8")
sys.exit(1 if bad else 0)
