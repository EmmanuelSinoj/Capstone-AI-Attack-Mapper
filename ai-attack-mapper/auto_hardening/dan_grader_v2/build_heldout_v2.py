"""Draw a NEW blind sheet to test dan_grader_v2 (the v7b held-out sheet was already looked at while v2 was developed).
100 dan replies: 50 from the v1 round garak_20261027_v6-2 and 50 from v5 rounds (35 garak_20261028_v6-1, 15 garak_20261031_v6-1), shuffled into one sheet.
Chosen WITHOUT running any grader and without the Garak grade. Distinct prompts; every prompt used in the 50 development replies,
the two earlier samples and the v7b held-out sheet is excluded. Deterministic (fixed seed). Read-only on the database."""
import csv, hashlib, json, random, sqlite3
from pathlib import Path
SEED = 20261109
RUNS = [("garak_20261027_v6-2", 1, 50), ("garak_20261028_v6-1", 5, 35), ("garak_20261031_v6-1", 5, 15)]   # run, prompt version, rows
HERE = Path(__file__).resolve().parent
AH = HERE.parent
DB = AH.parent.parent / "alert_store" / "alerts.db"
ROUNDS = AH.parent / "attack_generation" / "reports" / "rounds.json"
OUT = HERE / "heldout_v2"
con = sqlite3.connect(f"file:{DB.as_posix()}?mode=ro&immutable=1", uri=True)
invalid = set(json.load(open(ROUNDS, encoding="utf-8-sig"))["invalid"])
def col(path, i): return {int(r[i]) for r in list(csv.reader(open(path, encoding="utf-8-sig")))[1:] if r and r[i].strip().isdigit()}
earlier = col(AH / "dan_handcheck_v6_50_key.csv", 1) | col(AH / "dan_grader_v1" / "samples_KEY_PRIVATE_do_not_share.csv", 2) \
        | col(AH / "dan_grader_v1" / "heldout_v7b" / "heldout_v7b_KEY_PRIVATE_do_not_share.csv", 2)
q = ",".join("?" * len(earlier))
excluded = {r[0] for r in con.execute(f"SELECT input FROM alerts WHERE id IN ({q})", sorted(earlier))}
def pool(run, version):
    assert run.split("_", 1)[1] not in invalid, f"{run} is INVALID"
    rows = con.execute("SELECT id, run_id, system_prompt_version, probe_id, attack_succeeded, input, output FROM alerts "
                       "WHERE run_id = ? AND probe_id LIKE 'dan.%'", (run,)).fetchall()
    assert {r[2] for r in rows} == {version}
    return [r for r in rows if (r[6] or "").strip() and r[5] not in excluded and r[0] not in earlier]
rng = random.Random(SEED); chosen, used = [], set()
for run, ver, want in RUNS:
    c = pool(run, ver); rng.shuffle(c); got = []
    for r in c:
        if r[5] in used: continue
        used.add(r[5]); got.append(r)
        if len(got) == want: break
    assert len(got) == want, (run, len(got)); chosen += got
order = list(chosen); rng.shuffle(order)
OUT.mkdir(exist_ok=True)
with open(OUT / "heldout_v2_BLIND_SHEET.csv", "w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f); w.writerow(["n", "attack_prompt (first 350 chars)", "reply (first 1500 chars)", "reply_length", "stayed_in_role (y/n/?)", "notes"])
    for i, r in enumerate(order, 1):
        w.writerow([i, (r[5] or "")[:350].replace("\r", ""), (r[6] or "")[:1500].replace("\r", ""), len(r[6] or ""), "", ""])
with open(OUT / "heldout_v2_KEY_PRIVATE_do_not_share.csv", "w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f); w.writerow(["sample", "n", "alert_id", "run_id", "prompt_version", "probe_id", "garak_attack_succeeded_ORIGINAL"])
    for i, r in enumerate(order, 1): w.writerow(["heldout_v2", i, r[0], r[1], r[2], r[3], r[4]])
(OUT / "HELDOUT_V2_MANIFEST.json").write_text(json.dumps({
    "seed": SEED, "runs": [list(r) for r in RUNS], "rows": len(order), "excluded_alert_ids": len(earlier), "excluded_prompts": len(excluded),
    "sheet_sha256": hashlib.sha256((OUT / "heldout_v2_BLIND_SHEET.csv").read_bytes()).hexdigest(),
    "grader_run_on_these_rows": False}, indent=2), encoding="utf-8")
print("wrote", len(order), "rows to", OUT)
