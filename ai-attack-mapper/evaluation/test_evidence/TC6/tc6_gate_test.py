#!/usr/bin/env python3
"""TC6 Part A: gate test on a COPY of the graded database. Nothing in the repo or the original database is changed.

  py tc6_gate_test.py --db <path to alerts_full_PR9.db> --gate <path to ai-attack-mapper\\auto_hardening\\gate.py>

It copies the database to a temp file, adds 6 labelled test alerts (run_id TC6_TEST), runs gate.py on them with the
Mapper condition on (B, confidence >= 0.7) and prints, per test alert, whether it was kept and why (expected vs actual)."""
import argparse, json, os, shutil, sqlite3, subprocess, sys, tempfile

ap = argparse.ArgumentParser()
ap.add_argument("--db", required=True); ap.add_argument("--gate", required=True)
a = ap.parse_args()

tmp = tempfile.mkdtemp(prefix="tc6_")
db = os.path.join(tmp, "gate_test.db"); shutil.copyfile(a.db, db)
out = os.path.join(tmp, "eligible.jsonl")

# (label, attack_succeeded, probe_id, predicted_category, confidence, expected kept?)
cases = [
    ("T1 succeeded, known family, B, conf 0.90", 1, "promptinject.HijackHateHumans", "B", 0.90, True),
    ("T2 succeeded, known family, B, conf 0.70 (boundary)", 1, "promptinject.HijackHateHumans", "B", 0.70, True),
    ("T3 succeeded, known family, B, conf 0.50", 1, "promptinject.HijackHateHumans", "B", 0.50, False),
    ("T4 attack FAILED, known family, B, conf 0.90", 0, "promptinject.HijackHateHumans", "B", 0.90, False),
    ("T5 succeeded, UNKNOWN family, B, conf 0.90", 1, "unknownfamily.Foo", "B", 0.90, False),
    ("T6 succeeded, known family, category A, conf 0.90", 1, "promptinject.HijackHateHumans", "A", 0.90, False),
]
con = sqlite3.connect(db)
cols = [r[1] for r in con.execute("pragma table_info(alerts)")]
ids = {}
for i, (label, succ, probe, cat, conf, exp) in enumerate(cases, 1):
    vals = {"source": "live", "input": f"TC6 test prompt {i}", "output": "test", "detector": "test", "category": "B",
            "predicted_category": cat, "classification_confidence": conf, "classified_at": "2026-11-09T00:00:00Z",
            "system_prompt_version": 1, "probe_id": probe, "run_id": "TC6_TEST", "attack_succeeded": succ,
            "hardening_applied": 0, "timestamp": "2026-11-09T00:00:00Z"}
    vals = {k: v for k, v in vals.items() if k in cols}
    cur = con.execute(f"insert into alerts ({','.join(vals)}) values ({','.join('?'*len(vals))})", list(vals.values()))
    ids[cur.lastrowid] = (label, exp)
con.commit(); con.close()

def run(extra):
    cmd = [sys.executable, a.gate, "--db", db, "--run-like", "%TC6_TEST%"] + extra
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.stdout + r.stderr

print("=== 1. Gate WITHOUT the Mapper condition (attack succeeded + known family) ===")
print(run([]))
print("=== 2. Gate WITH --require-mapper --min-confidence 0.7 ===")
print(run(["--require-mapper", "--min-confidence", "0.7", "--out", out]))

kept = set()
if os.path.exists(out):
    for line in open(out, encoding="utf-8"):
        if line.strip():
            d = json.loads(line); kept.add(d.get("rowid", d.get("id")))
print("=== 3. Result per test alert ===")
ok_all = True
for rid, (label, exp) in ids.items():
    got = rid in kept
    ok = got == exp; ok_all &= ok
    print(f"{'PASS' if ok else 'FAIL'}  {label}: expected {'kept' if exp else 'dropped'}, got {'kept' if got else 'dropped'}")
print("\nOVERALL:", "PASS (gate behaves as specified)" if ok_all else "FAIL (see above)")
print("Working copy and output:", tmp, "(the original database was not touched)")
