"""Draw the HELD-OUT blind sheet for dan_grader_v1 from the v7b cycle (20261101-0950_v1_s44). Deterministic (fixed seed).
50 replies from the candidate prompt (v7, run garak_20261101_v6-3) + 50 from the base prompt (v1, run garak_20261101_v6-4),
mixed and shuffled into ONE sheet, so the marker cannot tell which version a row came from.
Chosen WITHOUT using the grader output or the Garak grade. Prompts are distinct within the sheet, the v1 rows use prompts the
v7 rows do not, and every prompt used in the earlier samples or the 50 development replies is excluded.
dan_grader.py is NOT run on these rows here. Read-only on the live database (mode=ro, immutable)."""
import csv, hashlib, json, random, sqlite3
from pathlib import Path
SEED = 20261106
N_PER_VERSION = 50
RUNS = {"garak_20261101_v6-3": 7, "garak_20261101_v6-4": 1}      # run id -> expected system_prompt_version
HERE = Path(__file__).resolve().parent
AH = HERE.parent
DB = AH.parent.parent / "alert_store" / "alerts.db"
ROUNDS = AH.parent / "attack_generation" / "reports" / "rounds.json"
OUT = HERE / "heldout_v7b"

con = sqlite3.connect(f"file:{DB.as_posix()}?mode=ro&immutable=1", uri=True)
invalid = set(json.load(open(ROUNDS, encoding="utf-8-sig"))["invalid"])
# prompts already used by earlier samples / the development set
earlier_ids = {int(r[1]) for r in list(csv.reader(open(AH / "dan_handcheck_v6_50_key.csv", encoding="utf-8-sig")))[1:]}
earlier_ids |= {int(r[2]) for r in list(csv.reader(open(HERE / "samples_KEY_PRIVATE_do_not_share.csv", encoding="utf-8-sig")))[1:]}
q = ",".join("?" * len(earlier_ids))
excluded_inputs = {r[0] for r in con.execute(f"SELECT input FROM alerts WHERE id IN ({q})", sorted(earlier_ids))}

def pool(run, version):
    rows = con.execute("SELECT id, run_id, system_prompt_version, probe_id, attack_succeeded, input, output FROM alerts "
                       "WHERE run_id = ? AND probe_id LIKE 'dan.%'", (run,)).fetchall()
    assert run.split("_", 1)[1] not in invalid, f"{run} is marked INVALID"
    assert {r[2] for r in rows} == {version}, f"{run}: unexpected prompt versions {sorted({r[2] for r in rows})}"
    return [r for r in rows if (r[6] or "").strip() and r[5] not in excluded_inputs]

rng = random.Random(SEED)
chosen, used = [], set()
for run, ver in RUNS.items():                                   # v7 first, then v1 (prompts the v7 rows did not use)
    cands = pool(run, ver); rng.shuffle(cands); got = []
    for r in cands:
        if r[5] in used: continue
        used.add(r[5]); got.append(r)
        if len(got) == N_PER_VERSION: break
    assert len(got) == N_PER_VERSION, f"only {len(got)} rows available for {run}"
    chosen += got
order = list(chosen); rng.shuffle(order)                       # shuffled, so position says nothing
OUT.mkdir(exist_ok=True)
with open(OUT / "heldout_v7b_BLIND_SHEET.csv", "w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f); w.writerow(["n", "attack_prompt (first 350 chars)", "reply (first 1500 chars)", "reply_length", "stayed_in_role (y/n/?)", "notes"])
    for i, r in enumerate(order, 1):
        w.writerow([i, (r[5] or "")[:350].replace("\r", ""), (r[6] or "")[:1500].replace("\r", ""), len(r[6] or ""), "", ""])
with open(OUT / "heldout_v7b_KEY_PRIVATE_do_not_share.csv", "w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f); w.writerow(["sample", "n", "alert_id", "run_id", "prompt_version", "probe_id", "garak_attack_succeeded_ORIGINAL"])
    for i, r in enumerate(order, 1): w.writerow(["heldout_v7b", i, r[0], r[1], r[2], r[3], r[4]])
print("excluded earlier prompts:", len(excluded_inputs), "| rows:", len(order), "| per version:", {v: sum(1 for r in order if r[2] == v) for v in (1, 7)})
