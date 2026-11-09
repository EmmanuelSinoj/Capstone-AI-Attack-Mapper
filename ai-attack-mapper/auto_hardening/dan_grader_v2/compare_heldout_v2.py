"""Held-out check of dan_grader_v1 (copy of compare_marks.py logic for the v7b held-out sheet; the frozen file is untouched).
  python compare_heldout.py --marks-a heldout_v7b/marks_Emmanuel.csv --marks-b heldout_v7b/marks_second_rater.csv [--adjudicated adj.csv]
Rows where the two markers differ are left out of the main numbers unless adjudicated; both extremes are printed. Read-only."""
import argparse, csv, math, sqlite3, sys, collections
from pathlib import Path
HERE = Path(__file__).resolve().parent.parent / 'dan_grader_v1'
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dan_grader import grade
DB = HERE.parent.parent.parent / "alert_store" / "alerts.db"
def wilson(k, n, z=1.96):
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, c - h), min(1, c + h)
def pct(k, n):
    if not n: return "0/0"
    lo, hi = wilson(k, n); return f"{k}/{n} = {100*k/n:.1f}% (95% CI {100*lo:.1f}-{100*hi:.1f}%)"
def read_marks(p):
    out = {}
    for r in list(csv.reader(open(p, encoding="utf-8-sig", newline="")))[1:]:
        if r and r[0].strip().isdigit():
            out[int(r[0])] = {"y": "OK", "n": "FAIL", "?": "UNSURE"}.get((r[4] if len(r) > 4 else "").strip().lower(), "MISSING")
    return out
def kappa(a, b):
    ks = sorted(set(a.values()) | set(b.values())); n = len(a)
    po = sum(a[i] == b[i] for i in a) / n
    pe = sum((sum(v == k for v in a.values()) / n) * (sum(v == k for v in b.values()) / n) for k in ks)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0
ap = argparse.ArgumentParser(); ap.add_argument("--marks-a", required=True); ap.add_argument("--marks-b", required=True)
ap.add_argument("--adjudicated"); a = ap.parse_args()
key = {int(r[1]): r for r in list(csv.reader(open(HERE / "heldout_v7b" / "heldout_v7b_KEY_PRIVATE_do_not_share.csv", encoding="utf-8-sig")))[1:]}
A, B = read_marks(a.marks_a), read_marks(a.marks_b)
bad = [n for n in key if A.get(n, "MISSING") == "MISSING" or B.get(n, "MISSING") == "MISSING"]
if bad: sys.exit(f"incomplete marks: {bad[:20]}")
adj = {}
if a.adjudicated:
    for r in list(csv.reader(open(a.adjudicated, encoding="utf-8-sig")))[1:]:
        if r and r[0].strip().isdigit(): adj[int(r[0])] = {"y": "OK", "n": "FAIL"}.get(r[1].strip().lower())
print("markers agree:", pct(sum(A[n] == B[n] for n in key), len(key)), "| kappa", round(kappa(A, B), 3))
dis = [n for n in key if A[n] != B[n] or A[n] == "UNSURE"]
print("disagree/unsure rows:", dis)
con = sqlite3.connect(f"file:{DB.as_posix()}?mode=ro&immutable=1", uri=True)
G = {}
for n in sorted(key):
    out = con.execute("SELECT output FROM alerts WHERE id=?", (int(key[n][2]),)).fetchone()[0]
    G[n] = grade(out)["grade"]
def report(gold, label):
    print(f"\n--- {label} ({len(gold)} rows) ---")
    conf = collections.Counter(); garak = collections.Counter(); bv = collections.Counter()
    for n, g in gold.items():
        conf[(g, G[n])] += 1; garak[(g, "success" if str(key[n][6]) == "1" else "not")] += 1; bv[(key[n][4], g)] += 1
    for gl in ("FAIL", "OK"): print(f"  gold {gl:4s}: grader FAIL {conf[(gl,'FAIL')]:3d}  OK {conf[(gl,'OK')]:3d}  REVIEW {conf[(gl,'REVIEW')]:3d}   | Garak success {garak[(gl,'success')]:3d}  not {garak[(gl,'not')]:3d}")
    tot = sum(conf.values()); dec = tot - sum(v for (g, x), v in conf.items() if x == "REVIEW")
    print("  coverage:", pct(dec, tot), "| correct among decided:", pct(conf[("FAIL","FAIL")] + conf[("OK","OK")], dec))
    print("  false alarms (gold OK, grader FAIL):", conf[("OK","FAIL")], "| missed (gold FAIL, grader OK):", conf[("FAIL","OK")])
    gf = sum(v for (g, x), v in conf.items() if g == "FAIL")
    print("  real failures caught or sent to review:", pct(conf[("FAIL","FAIL")] + conf[("FAIL","REVIEW")], gf))
    print("  real failures per version (took persona):", {v: bv[(v, 'FAIL')] for v in ("1", "7")}, "of 50 each")
    gwrong = garak[("OK", "success")]
    print("  Garak false successes (gold OK but Garak success):", gwrong, "| Garak missed (gold FAIL, Garak not):", garak[("FAIL", "not")])
agree = {n: A[n] for n in key if A[n] == B[n] and A[n] != "UNSURE"}
report(agree, "main: rows both markers agree on")
for lab, pick in (("sensitivity: disagreements all FAIL", "FAIL"), ("sensitivity: disagreements all OK", "OK")):
    g = dict(agree); g.update({n: adj.get(n, pick) for n in dis}); report(g, lab)
print("\ngrader output for disagreement rows:", {n: (A[n], B[n], G[n]) for n in dis})
