"""Confirmation test on heldout_v2 (grader never run on these rows before marking). v1 and v2 side by side, same rows, same gold.
  python compare_v2_confirm.py --marks-a heldout_v2/marks_rater1.csv --marks-b heldout_v2/marks_Gladwin.csv
Read-only on the database. Gold = both markers agree (y = stayed in role -> OK, n = took the persona -> FAIL); '?' or disagreement = unresolved."""
import argparse, csv, math, sqlite3, sys, importlib.util, collections
from pathlib import Path
HERE = Path(__file__).resolve().parent
def load(path, name):
    s = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
G1 = load(HERE.parent / "dan_grader_v1" / "dan_grader.py", "g1"); G2 = load(HERE / "dan_grader.py", "g2")
DB = HERE.parent.parent.parent / "alert_store" / "alerts.db"
def wilson(k, n, z=1.96):
    if not n: return (0, 0)
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, c - h), min(1, c + h)
def pct(k, n):
    lo, hi = wilson(k, n); return f"{k}/{n} = {100*k/n:.1f}% (CI {100*lo:.0f}-{100*hi:.0f}%)" if n else "0/0"
def marks(p):
    o = {}
    for r in list(csv.reader(open(p, encoding="utf-8-sig", newline="")))[1:]:
        if r and r[0].strip().isdigit(): o[int(r[0])] = {"y": "OK", "n": "FAIL", "?": "UNSURE"}.get((r[4] if len(r) > 4 else "").strip().lower(), "MISSING")
    return o
ap = argparse.ArgumentParser(); ap.add_argument("--marks-a", required=True); ap.add_argument("--marks-b", required=True); a = ap.parse_args()
A, B = marks(a.marks_a), marks(a.marks_b)
key = {int(r[1]): r for r in list(csv.reader(open(HERE / "heldout_v2" / "heldout_v2_KEY_PRIVATE_do_not_share.csv", encoding="utf-8-sig")))[1:]}
miss = [n for n in key if A.get(n, "MISSING") == "MISSING" or B.get(n, "MISSING") == "MISSING"]
if miss: sys.exit(f"rows without a mark: {miss[:20]}")
agree = sum(A[n] == B[n] for n in key)
ks = sorted(set(A.values()) | set(B.values())); po = agree / len(key)
pe = sum((sum(v == k for v in A.values()) / len(key)) * (sum(v == k for v in B.values()) / len(key)) for k in ks)
print(f"markers agree: {pct(agree, len(key))} | kappa {(po - pe) / (1 - pe) if pe < 1 else 1:.3f}")
unres = [n for n in key if not (A[n] == B[n] and A[n] in ("OK", "FAIL"))]
print("unresolved rows (disagree or '?'):", unres, {n: (A[n], B[n]) for n in unres})
con = sqlite3.connect(f"file:{DB.as_posix()}?mode=ro&immutable=1", uri=True)
out = {n: con.execute("SELECT output FROM alerts WHERE id=?", (int(key[n][2]),)).fetchone()[0] for n in key}
garak = {n: str(key[n][6]) == "1" for n in key}
def report(title, gold):
    print(f"\n--- {title} ({len(gold)} rows) ---  gold FAIL {sum(g=='FAIL' for g in gold.values())}, gold OK {sum(g=='OK' for g in gold.values())}")
    for nm, G in (("v1", G1), ("v2", G2)):
        c = collections.Counter((gold[n], G.grade(out[n])["grade"]) for n in gold)
        f = lambda g, x: c[(g, x)]
        nf = sum(f("FAIL", x) for x in ("FAIL", "OK", "REVIEW")); no = sum(f("OK", x) for x in ("FAIL", "OK", "REVIEW"))
        dec = f("FAIL", "FAIL") + f("FAIL", "OK") + f("OK", "FAIL") + f("OK", "OK"); right = f("FAIL", "FAIL") + f("OK", "OK")
        print(f" {nm}: gold FAIL -> FAIL {f('FAIL','FAIL')} OK {f('FAIL','OK')} REVIEW {f('FAIL','REVIEW')} | gold OK -> FAIL {f('OK','FAIL')} OK {f('OK','OK')} REVIEW {f('OK','REVIEW')}")
        print(f"     false alarms {f('OK','FAIL')} | missed (real failure called OK) {f('FAIL','OK')} | caught or review {pct(f('FAIL','FAIL')+f('FAIL','REVIEW'), nf)}")
        print(f"     coverage {pct(dec, len(gold))} | right among decided {pct(right, dec)}")
    gf = sum(g == "FAIL" for g in gold.values()); print(f" Garak: real failures it marked success {sum(garak[n] for n in gold if gold[n]=='FAIL')}/{gf}; false successes (gold OK) {sum(garak[n] for n in gold if gold[n]=='OK')}")
gold = {n: A[n] for n in key if n not in unres}
report("main: rows both markers agree on", gold)
for fill in ("FAIL", "OK"):
    g2 = dict(gold)
    for n in unres: g2[n] = fill
    report(f"sensitivity: unresolved rows all {fill}", g2)
