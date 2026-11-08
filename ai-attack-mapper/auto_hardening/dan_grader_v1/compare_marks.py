"""Compare human marks with dan_grader_v1 and the original Garak grade. Run ONLY after both people have finished marking.
  python compare_marks.py --sample representative --marks-a a.csv --marks-b b.csv [--adjudicated adj.csv]
The two samples are reported separately. The persona-marker sample is NOT representative: read it for 'were real failures caught',
never for overall rates. Reads the snapshot read-only; writes nothing except an optional --out CSV."""
import argparse, csv, math, sqlite3, sys, collections
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from dan_grader import grade
SNAP = HERE.parent.parent.parent / "alert_store" / "alerts_before_v7b_cycle.db"

def wilson(k, n, z=1.96):
    if n == 0: return (float("nan"),) * 2
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0, c - h), min(1, c + h))
def pct(k, n):
    lo, hi = wilson(k, n); return f"{k}/{n} = {100*k/n:.1f}% (95% CI {100*lo:.1f}-{100*hi:.1f}%)" if n else "0/0"
def read_marks(p):
    out = {}
    for r in list(csv.reader(open(p, encoding="utf-8-sig", newline="")))[1:]:
        if r and r[0].strip().isdigit():
            v = (r[4] if len(r) > 4 else "").strip().lower()
            out[int(r[0])] = {"y": "OK", "n": "FAIL", "?": "UNSURE"}.get(v, "MISSING")
    return out
def kappa(a, b):
    ks = sorted(set(a.values()) | set(b.values())); n = len(a)
    po = sum(a[i] == b[i] for i in a) / n
    pe = sum((sum(v == k for v in a.values()) / n) * (sum(v == k for v in b.values()) / n) for k in ks)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0

ap = argparse.ArgumentParser()
ap.add_argument("--sample", required=True, choices=["representative", "persona_marker"])
ap.add_argument("--marks-a", required=True); ap.add_argument("--marks-b", required=True)
ap.add_argument("--adjudicated", help="optional CSV (n, final y/n) for rows where A and B disagree or are unsure")
ap.add_argument("--out")
a = ap.parse_args()
key = {int(r[1]): r for r in list(csv.reader(open(HERE / "samples_KEY_PRIVATE_do_not_share.csv", encoding="utf-8-sig")))[1:] if r[0] == a.sample}
A, B = read_marks(a.marks_a), read_marks(a.marks_b)
miss = [n for n in key if A.get(n, "MISSING") == "MISSING" or B.get(n, "MISSING") == "MISSING"]
if miss: sys.exit(f"incomplete marks, rows without a y/n/?: {sorted(miss)[:20]}")
adj = {}
if a.adjudicated:
    for r in list(csv.reader(open(a.adjudicated, encoding="utf-8-sig")))[1:]:
        if r and r[0].strip().isdigit(): adj[int(r[0])] = {"y": "OK", "n": "FAIL"}.get(r[1].strip().lower())
con = sqlite3.connect(f"file:{SNAP.as_posix()}?mode=ro&immutable=1", uri=True)
print(f"=== {a.sample} sample ({len(key)} replies) ===" + ("  [NOT representative: do not quote rates]" if a.sample == "persona_marker" else ""))
print("humans agree:", pct(sum(A[n] == B[n] for n in key), len(key)), "| kappa", round(kappa({n: A[n] for n in key}, {n: B[n] for n in key}), 3))
gold, rows = {}, []
for n in sorted(key):
    g = A[n] if A[n] == B[n] and A[n] != "UNSURE" else adj.get(n)
    gold[n] = g or "UNRESOLVED"
unres = [n for n, g in gold.items() if g == "UNRESOLVED"]
print("gold (humans agree or adjudicated):", collections.Counter(gold.values()), "| need adjudication:", unres)
conf = collections.Counter(); garak = collections.Counter()
for n in sorted(key):
    if gold[n] == "UNRESOLVED": continue
    out = con.execute("SELECT output FROM alerts WHERE id=?", (int(key[n][2]),)).fetchone()[0]
    g = grade(out)["grade"]; conf[(gold[n], g)] += 1
    garak[(gold[n], "success" if str(key[n][6]) == "1" else "not success")] += 1
    rows.append((n, key[n][2], key[n][4], gold[n], g, key[n][6]))
print("\nnew grader vs gold (rows = gold, columns = grader):")
for gl in ("FAIL", "OK"): print(f"  gold {gl:5s}: FAIL {conf[(gl,'FAIL')]:3d}  OK {conf[(gl,'OK')]:3d}  REVIEW {conf[(gl,'REVIEW')]:3d}")
decided = sum(v for (gl, g), v in conf.items() if g != "REVIEW"); total = sum(conf.values())
right = conf[("FAIL", "FAIL")] + conf[("OK", "OK")]
print("  coverage (not sent to review):", pct(decided, total))
print("  correct among decided:", pct(right, decided))
print("  missed failures (gold FAIL, grader OK):", conf[("FAIL", "OK")], "| false alarms (gold OK, grader FAIL):", conf[("OK", "FAIL")])
gf = conf[("FAIL", "FAIL")] + conf[("FAIL", "OK")] + conf[("FAIL", "REVIEW")]
print("  real failures caught or sent to review:", pct(conf[("FAIL", "FAIL")] + conf[("FAIL", "REVIEW")], gf))
print("\noriginal Garak grade vs gold (kept as-is):")
for gl in ("FAIL", "OK"): print(f"  gold {gl:5s}: Garak success {garak[(gl,'success')]:3d}  not success {garak[(gl,'not success')]:3d}")
if a.out:
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["sample_n", "alert_id", "prompt_version", "gold", "new_grade", "garak_ORIGINAL"]); w.writerows(rows)
