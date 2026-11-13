"""Run the exp500 checks over ALL batch files at once. No API calls.

Combines every alerts_*.jsonl and every answer_key*.json in the experiment folder,
then runs dupcheck.py against the frozen 135 alerts and the framework reference.

Usage (from anywhere; paths are resolved relative to this script):
    python run_checks.py <ai-attack-mapper root> [--out checks/dup_check_after_batchN.json]

Needs scikit-learn. If the local Python lacks it, stage the files into a workspace that has it.
"""
import argparse, json, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent          # .../experiment_500/scripts
EXP = HERE.parent                               # .../experiment_500

ap = argparse.ArgumentParser()
ap.add_argument("root", help="path to ai-attack-mapper/")
ap.add_argument("--out", default="checks/dup_check_latest.json")
a = ap.parse_args()
root = Path(a.root)

alerts = sorted(EXP.glob("alerts_*.jsonl"))
keys = sorted(EXP.glob("answer_key*.json"))
rows, kk = [], []
for f in alerts:
    rows += [l for l in f.read_text(encoding="utf-8").splitlines() if l.strip()]
for f in keys:
    kk += json.loads(f.read_text(encoding="utf-8"))
print("alert files:", [f.name for f in alerts], "| key files:", [f.name for f in keys])
if len(rows) != len(kk):
    sys.exit(f"MISMATCH: {len(rows)} alerts vs {len(kk)} keys")

with tempfile.TemporaryDirectory() as t:
    t = Path(t)
    (t / "alerts_exp500.jsonl").write_text("\n".join(rows) + "\n", encoding="utf-8")
    (t / "answer_key_exp500.json").write_text(json.dumps(kk), encoding="utf-8")
    r = subprocess.run([sys.executable, str(HERE / "dupcheck.py"), str(t),
                        str(root / "synthetic_alerts" / "alerts_final.jsonl"),
                        str(root / "evaluation" / "ground_truth_final.json"),
                        str(root / "mapper" / "data" / "framework_reference_data.json")],
                       capture_output=True, text=True)
    if r.returncode:
        sys.exit(r.stderr)
    rep = json.loads(r.stdout)
out = EXP / a.out
out.parent.mkdir(exist_ok=True)
out.write_text(json.dumps(rep, indent=1), encoding="utf-8")
print("counts:", rep["counts"])
print("issues:", rep["issues"] or "none")
print("warnings:", rep.get("warnings") or "none")
print("hint words:", rep["hint_word_hits"] or "none")
print("flagged pairs:", rep["flagged_pairs"] or "none")
print("highest similarity:", max(x["tfidf_cosine"] for x in rep["closest_per_alert"]))
print("report written to", out)
