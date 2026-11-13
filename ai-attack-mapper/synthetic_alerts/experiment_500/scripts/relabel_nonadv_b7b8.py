"""Relabel research demonstrations in batches 7-8 from non_adversarial=True to False (user request 2026-11-13).
Rule (as in the 135 and batches 2-6): non_adversarial only when there is no attacker, or for authorised testing.
Kept True after review: B045 (reporter cloned his own voice to log in to his own account; no victim, no attacker)
and D053 (Freysa: a sanctioned public challenge whose operator invited players to break the agent).
Also removes the '-> non_adversarial' wording from the label notes / deciding-rule notes of flipped cases.
"""
import csv, json, re, sys
from pathlib import Path

D = Path(sys.argv[1])
FLIP = ("A053 A058 B046 B047 B048 B052 B054 B055 B056 B057 B058 B059 B061 B062 B063 B064 "
        "C056 C057 C064 C065 C071 C073 D056 D058 D059 D061").split()
KEEP = {"B045", "D053"}
FLIP = {"EXP500-" + i for i in FLIP}
PAT = re.compile(r"\s*(?:\(|;\s*)?(?:Authorised|Disclosed|Vendor|Public|Open public)?[^.;()]*->\s*non_adversarial\.?\)?")

def clean(note):
    new = PAT.sub("", note).rstrip()
    if new and not new.endswith((".", ")")): new += "."
    return new + " Research demonstration of an attack -> adversarial."

done = set()
for b in (7, 8):
    kp = D / f"answer_key_batch{b}.json"
    keys = json.loads(kp.read_text(encoding="utf-8"))
    notes_by_id = {}
    for k in keys:
        if k["case_id"] in FLIP:
            assert k["non_adversarial"] is True, k["case_id"]
            k["non_adversarial"] = False
            k["label_note"] = clean(k["label_note"])
            notes_by_id[k["case_id"]] = k["label_note"]
            done.add(k["case_id"])
    with open(kp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=1, ensure_ascii=False); f.write("\n")
    sp = D / f"source_notes_batch{b}.csv"
    with open(sp, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f)); fields = list(rows[0])
    for r in rows:
        if r["id"] in notes_by_id: r["deciding_rule_note"] = notes_by_id[r["id"]]
    with open(sp, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(rows)
missing = FLIP - done
assert not missing, missing
print("flipped", len(done), "| kept non_adversarial:", sorted(KEEP))
