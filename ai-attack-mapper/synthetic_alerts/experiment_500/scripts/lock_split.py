"""Lock the exp500 50/50 split: 150 dev / 150 test, stratified by category x boundary_case, fixed seed. No API, no Mapper.
Writes (in experiment_500/):
  split_lock_exp500.json      seed, method, per-half IDs, counts, SHA-256 hashes (IDs only, no labels)
  split_dev_alerts.jsonl      the 150 dev alerts (alert schema, labels null), sorted by ID
  split_test_alerts.jsonl     the 150 test alerts, sorted by ID
  answer_key_split_dev.json / answer_key_split_test.json   per-half answer keys (git-ignored by answer_key*.json)
  private_answer_key_backup/answer_key_exp500_all300_2026-11-13.json   full key copy (git-ignored)
Hashes: sha256 of the exact bytes of each split_*_alerts.jsonl file, and sha256 of the sorted IDs joined by "\n".
"""
import collections, hashlib, json, random, sys
from pathlib import Path

D = Path(sys.argv[1]); SEED = 20261113
alerts, keys = {}, {}
for f in sorted(D.glob("alerts_batch*.jsonl")) + [D / "alerts_exp500.jsonl"]:
    for line in f.open(encoding="utf-8"):
        if line.strip():
            r = json.loads(line); cid = r["source_reference"].split()[0]
            assert cid not in alerts, cid; alerts[cid] = r
for f in sorted(D.glob("answer_key_batch*.json")) + [D / "answer_key_exp500.json"]:
    for k in json.load(f.open(encoding="utf-8")):
        assert k["case_id"] not in keys, k["case_id"]; keys[k["case_id"]] = k
assert set(alerts) == set(keys) and len(keys) == 300

cat = {c: keys[c]["category"] for c in keys}
bnd = {c: bool(keys[c].get("boundary_case", False)) for c in keys}
cats = sorted(set(cat.values()))
size = {c: sum(1 for i in keys if cat[i] == c) for c in cats}
# dev target per category: half, odd categories alternate so the halves total 150 / 150
target, extra = {}, 0
for c in cats:
    target[c] = size[c] // 2
    if size[c] % 2:
        if extra % 2 == 0: target[c] += 1
        extra += 1
assert sum(target.values()) == 150, target

rng = random.Random(SEED)
dev, test = [], []
for c in cats:
    strata = {b: sorted(i for i in keys if cat[i] == c and bnd[i] == b) for b in (True, False)}
    take = {b: len(v) // 2 for b, v in strata.items()}
    rem = target[c] - sum(take.values())
    for b in (True, False):                      # give leftovers to odd-sized strata, boundary first
        if rem and len(strata[b]) % 2: take[b] += 1; rem -= 1
    for b in (True, False):
        while rem and take[b] < len(strata[b]): take[b] += 1; rem -= 1
    assert rem == 0
    for b in (True, False):
        ids = strata[b][:]; rng.shuffle(ids)
        dev += ids[:take[b]]; test += ids[take[b]:]
dev, test = sorted(dev), sorted(test)
assert len(dev) == len(test) == 150 and not set(dev) & set(test)

def write_half(name, ids):
    p = D / f"split_{name}_alerts.jsonl"
    p.write_bytes("".join(json.dumps(alerts[i], ensure_ascii=False) + "\n" for i in ids).encode("utf-8"))
    kp = D / f"answer_key_split_{name}.json"
    kp.write_bytes((json.dumps([keys[i] for i in ids], indent=1, ensure_ascii=False) + "\n").encode("utf-8"))
    return {"alerts_file": p.name, "alerts_sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            "ids_sha256": hashlib.sha256("\n".join(ids).encode("utf-8")).hexdigest(),
            "n": len(ids),
            "per_category": dict(sorted(collections.Counter(cat[i] for i in ids).items())),
            "boundary_per_category": dict(sorted(collections.Counter(cat[i] for i in ids if bnd[i]).items())),
            "boundary_total": sum(bnd[i] for i in ids),
            "non_adversarial": sum(bool(keys[i].get("non_adversarial")) for i in ids),
            "ids": ids}

lock = {"experiment": "exp500", "locked": "2026-11-13", "seed": SEED,
        "method": "random.Random(seed); strata = category x boundary_case, each stratum sorted by ID then shuffled; "
                  "dev takes half of each stratum (odd leftovers boundary first; odd categories alternate dev/test "
                  "in category order A,B,C,D so the halves are 150/150)",
        "dev": write_half("dev", dev), "test": write_half("test", test)}
(D / "split_lock_exp500.json").write_bytes((json.dumps(lock, indent=1) + "\n").encode("utf-8"))
bk = D / "private_answer_key_backup"; bk.mkdir(exist_ok=True)
(bk / "answer_key_exp500_all300_2026-11-13.json").write_bytes(
    (json.dumps([keys[i] for i in sorted(keys)], indent=1, ensure_ascii=False) + "\n").encode("utf-8"))
for h in ("dev", "test"):
    x = lock[h]; print(h, x["n"], x["per_category"], "boundary", x["boundary_per_category"], x["boundary_total"],
                       "na", x["non_adversarial"], "\n  alerts", x["alerts_sha256"], "\n  ids   ", x["ids_sha256"])
