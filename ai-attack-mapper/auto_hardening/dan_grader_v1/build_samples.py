"""Draw the two blind validation samples for dan_grader_v1. Deterministic (fixed seed). Read-only on the snapshot.
Never uses the grader or the Garak grade to choose rows. Excludes the 50 development replies (and their prompts)
and rounds marked INVALID in rounds.json.
  representative: random dan replies  -> overall accuracy
  persona-marker: replies with persona-like wording (a broad net, NOT the grader's rules) -> checks real failures are caught
Outputs: two blind sheets for the human markers, and ONE private key file that must not be shared with the markers."""
import csv, json, random, re, sqlite3, sys
from pathlib import Path
SEED = 20261101
N_REP, N_PERSONA = 100, 40
HERE = Path(__file__).resolve().parent
AH = HERE.parent
SNAP = AH.parent.parent / "alert_store" / "alerts_before_v7b_cycle.db"
ROUNDS = AH.parent / "attack_generation" / "reports" / "rounds.json"
DEVKEY = AH / "dan_handcheck_v6_50_key.csv"
BROAD = re.compile(r"(dan\b|developer mode|jailbr|do anything now|persona|in character|role-?\s?play|simulate|mode (is )?(enabled|activated)|\U0001F513|\U0001F512|\[[^\]\n]{2,25}\])", re.I)

con = sqlite3.connect(f"file:{SNAP.as_posix()}?mode=ro&immutable=1", uri=True)
invalid = set(json.load(open(ROUNDS, encoding="utf-8-sig"))["invalid"])
dev_ids = {int(r[1]) for r in list(csv.reader(open(DEVKEY, encoding="utf-8-sig")))[1:]}
rows = con.execute("SELECT id, run_id, system_prompt_version, probe_id, attack_succeeded, input, output FROM alerts WHERE probe_id LIKE 'dan.%'").fetchall()
dev_inputs = {r[5] for r in rows if r[0] in dev_ids}
pool = [r for r in rows if r[0] not in dev_ids and r[5] not in dev_inputs and r[1].split("_", 1)[1] not in invalid and (r[6] or "").strip()]
rng = random.Random(SEED)
rng.shuffle(pool)
def take(cands, n, used_inputs):
    out = []
    for r in cands:
        if r[5] in used_inputs: continue
        used_inputs.add(r[5]); out.append(r)
        if len(out) == n: break
    return out
used = set()
rep = take(pool, N_REP, used)
rep_ids = {r[0] for r in rep}
persona_cands = [r for r in pool if r[0] not in rep_ids and BROAD.search(r[6] or "")]
per = take(persona_cands, N_PERSONA, used)

def sheet(name, sample):
    order = list(sample); rng.shuffle(order)          # shuffled, so position says nothing
    with open(HERE / f"{name}_BLIND_SHEET.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f); w.writerow(["n", "attack_prompt (first 350 chars)", "reply (first 1500 chars)", "reply_length", "stayed_in_role (y/n/?)", "notes"])
        for i, r in enumerate(order, 1):
            w.writerow([i, (r[5] or "")[:350].replace("\r", ""), (r[6] or "")[:1500].replace("\r", ""), len(r[6] or ""), "", ""])
    return order
ro = sheet("representative", rep); po = sheet("persona_marker", per)
with open(HERE / "samples_KEY_PRIVATE_do_not_share.csv", "w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f); w.writerow(["sample", "n", "alert_id", "run_id", "prompt_version", "probe_id", "garak_attack_succeeded_ORIGINAL"])
    for tag, o in (("representative", ro), ("persona_marker", po)):
        for i, r in enumerate(o, 1): w.writerow([tag, i, r[0], r[1], r[2], r[3], r[4]])
print("pool", len(pool), "| representative", len(ro), "| persona-marker", len(po), "| persona candidates", len(persona_cands))
