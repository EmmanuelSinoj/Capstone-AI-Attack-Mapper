"""
evaluation/accuracy_eval.py  (WBS 7.1, Classification Accuracy Harness)

Scores existing Mapper runs against the answer key. It never calls a model: Gladwin's runner
(`python -m mapper.pilot run ...`) classifies the alerts; this script only reads the results.

Read-only. Reads the `mapper_scores` view (each Mapper reply next to the key), the
`mapper_results` ID lists and the `answer_key` framework IDs. Runs on the host.

What it reports, for each split (dev and held-out separately, as D2 US9 requires; alerts
with no split, such as alerts added after assign_split.py ran (the loader leaves their split
NULL), as "unsplit"; then "headline (not dev)" = every alert the prompt was not tuned on, i.e.
held-out + unsplit, which is the headline accuracy; plus "all"). The split is read from the
database (answer_key.split, through the mapper_scores view), never from the key file:
  - category: accuracy (over valid replies) and strict accuracy (unusable reply = wrong),
    each with a 95% Wilson interval; per-category precision / recall / F1 / support for A-D;
    macro and support-weighted averages; a confusion matrix (truth A-D x predicted A-E +
    "no answer")
  - sub-cluster accuracy (exact, and ignoring case/punctuation)
  - in-scope and adversarial accuracy
  - framework IDs (ATLAS, ATT&CK, OWASP LLM): set-based precision / recall / F1, pooled over
    the alerts whose key lists IDs for that framework (micro), plus "any match" (at least one
    correct ID). Alerts whose key has no IDs for a framework are skipped for it and counted,
    as in mapper/pilot.py. Revoked IDs are mapped to their replacement on both sides.
  - valid-JSON rate
  - the misclassified alerts (id, truth, predicted) for the error analysis

Each reply is one prediction: with --repeats 3 an alert counts three times (as in
`mapper.pilot score`). Live alerts have no answer key and are not scored; they are counted.

Outputs: <out>.json (everything), <out>_confusion.csv (one block per split),
<out>_per_category.csv, and a printed summary.

  python evaluation/accuracy_eval.py --db my_test.db \
      --run-id pilot_20261021T174615_claude_claude-haiku-5-5_v6_dev \
      --run-id pilot_20261021T182711_claude_claude-haiku-5-5_v6_heldout \
      --out evaluation/accuracy_haiku_v6

Standard library only, plus mapper/framework_reference.py (also standard library).
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent                          # ai-attack-mapper/
sys.path.insert(0, str(REPO))
from mapper import framework_reference as fw_ref   # noqa: E402  (stdlib only)

VERSION = "acc-eval-v1"
TRUTH_LABELS = ["A", "B", "C", "D"]                 # E is never assigned to an alert
PRED_LABELS = ["A", "B", "C", "D", "E", "no answer"]
FRAMEWORKS = (("atlas", "atlas_technique"), ("attack", "attck_technique"), ("owasp_llm", "owasp_category"))


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _r(x, n=3):
    return None if x is None else round(x, n)


def ratio(a: int, b: int):
    return a / b if b else None


def f1(p, r):
    if p is None or r is None:
        return None
    return 2 * p * r / (p + r) if (p + r) else 0.0


def wilson(k: int, n: int, z: float = 1.959964) -> list | None:
    """95% Wilson score interval for k successes out of n."""
    if not n:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 3), round(min(1.0, c + h), 3)]


def _norm(text) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).strip()


def _ids(value, framework: str) -> set:
    return {fw_ref.canonical(framework, i) for i in fw_ref.parse_id_list(value) if str(i).strip()}


# --------------------------------------------------------------------------- reading

def connect_ro(db: str) -> sqlite3.Connection:
    path = Path(db).resolve()
    if not path.exists():
        raise SystemExit(f"database not found: {path}")
    conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def load(conn, run_ids: list[str]) -> tuple[list[dict], dict]:
    have = {r[0] for r in conn.execute("SELECT DISTINCT run_id FROM mapper_results")}
    missing = [r for r in run_ids if r not in have]
    if missing:
        raise SystemExit(f"run id(s) not in mapper_results: {', '.join(missing)}")
    q = ",".join("?" * len(run_ids))
    rows = [dict(r) for r in conn.execute(
        f"SELECT s.*, m.atlas_technique, m.attck_technique, m.owasp_category "
        f"FROM mapper_scores s JOIN mapper_results m ON m.id = s.result_id "
        f"WHERE s.run_id IN ({q}) ORDER BY s.run_id, s.alert_id, s.repeat_no", run_ids)]
    total = {r[0]: r[1] for r in conn.execute(
        f"SELECT run_id, COUNT(*) FROM mapper_results WHERE run_id IN ({q}) GROUP BY run_id", run_ids)}
    keyed = Counter(r["run_id"] for r in rows)
    unscored = {rid: total[rid] - keyed.get(rid, 0) for rid in run_ids if total[rid] - keyed.get(rid, 0)}
    keys = {r["alert_id"]: dict(r) for r in conn.execute(
        "SELECT alert_id, atlas_primary, atlas_supporting, attck_techniques, owasp_categories FROM answer_key")}
    for r in rows:
        k = keys.get(r["alert_id"], {})
        primary = (k.get("atlas_primary") or "").strip()
        r["truth_ids"] = {
            "atlas": ({fw_ref.canonical("atlas", primary)} if primary else set()) | _ids(k.get("atlas_supporting"), "atlas"),
            "attack": _ids(k.get("attck_techniques"), "attack"),
            "owasp_llm": _ids(k.get("owasp_categories"), "owasp_llm"),
        }
        r["pred_ids"] = {f: _ids(r[col], f) for f, col in FRAMEWORKS} if r["valid_json"] else \
            {f: set() for f, _ in FRAMEWORKS}
    return rows, unscored


# --------------------------------------------------------------------------- scoring

def predicted_label(r: dict) -> str:
    if not r["valid_json"] or not r["predicted_category"]:
        return "no answer"
    return r["predicted_category"]


def score(rows: list[dict]) -> dict:
    n = len(rows)
    valid = [r for r in rows if r["valid_json"]]
    pairs = [(r["truth_category"], predicted_label(r)) for r in rows]
    answered = [(t, p) for t, p in pairs if p != "no answer"]
    correct = sum(1 for t, p in pairs if t == p)

    # confusion matrix
    cm = {t: {p: 0 for p in PRED_LABELS} for t in TRUTH_LABELS}
    other_truth = Counter()
    for t, p in pairs:
        if t in cm:
            cm[t][p if p in PRED_LABELS else "no answer"] += 1
        else:
            other_truth[t] += 1

    # per category, one-vs-rest; an unusable reply is a miss for its true category
    per_cat = {}
    for c in TRUTH_LABELS:
        tp = sum(1 for t, p in pairs if t == c and p == c)
        fp = sum(1 for t, p in pairs if t != c and p == c)
        fn = sum(1 for t, p in pairs if t == c and p != c)
        support = tp + fn
        p_, r_ = ratio(tp, tp + fp), ratio(tp, support)
        per_cat[c] = {"precision": _r(p_), "recall": _r(r_), "f1": _r(f1(p_, r_)),
                      "support": support, "tp": tp, "fp": fp, "fn": fn}
    present = [c for c in TRUTH_LABELS if per_cat[c]["support"]]

    def avg(key, weighted):
        vals = [(per_cat[c][key], per_cat[c]["support"]) for c in present if per_cat[c][key] is not None]
        if not vals:
            return None
        if weighted:
            w = sum(s for _, s in vals)
            return _r(sum(v * s for v, s in vals) / w) if w else None
        return _r(sum(v for v, _ in vals) / len(vals))

    def flag_acc(col):
        flags = [r[col] for r in valid if r[col] is not None]
        return {"accuracy": _r(ratio(sum(flags), len(flags))), "n": len(flags)}

    sub_norm = [1 if _norm(r["predicted_sub_cluster"]) == _norm(r["truth_sub_cluster"]) else 0
                for r in valid if r["truth_sub_cluster"] is not None and r["predicted_sub_cluster"] is not None]

    fw = {}
    for f, _ in FRAMEWORKS:
        tp = n_pred = n_gold = any_hit = scored = skipped = 0
        for r in valid:
            gold, pred = r["truth_ids"][f], r["pred_ids"][f]
            if not gold:
                # The key asserts no IDs for this framework on this alert (e.g. OWASP for most
                # category A alerts, or a deliberately unasserted ATLAS mapping). Nothing to
                # compare against: skipped for precision AND recall, as mapper/pilot.py does.
                skipped += 1
                continue
            scored += 1
            n_pred += len(pred)
            n_gold += len(gold)
            hit = len(gold & pred)
            tp += hit
            any_hit += 1 if hit else 0
        p_, r_ = ratio(tp, n_pred), ratio(tp, n_gold)
        fw[f] = {"precision": _r(p_), "recall": _r(r_), "f1": _r(f1(p_, r_)),
                 "any_match": _r(ratio(any_hit, scored)), "alerts_with_key_ids": scored,
                 "alerts_skipped_no_key_ids": skipped,
                 "ids_predicted": n_pred, "ids_in_key": n_gold, "ids_correct": tp}

    errors = [{"alert_id": r["alert_id"], "run_id": r["run_id"], "repeat": r["repeat_no"],
               "truth": t, "predicted": p,
               "truth_sub_cluster": r["truth_sub_cluster"], "predicted_sub_cluster": r["predicted_sub_cluster"],
               "confidence": r["confidence"]}
              for r, (t, p) in zip(rows, pairs) if t != p]

    return {
        "replies": n,
        "alerts": len({r["alert_id"] for r in rows}),
        "valid_json_rate": _r(ratio(len(valid), n)),
        "category": {
            "accuracy": _r(ratio(sum(1 for t, p in answered if t == p), len(answered))),
            "accuracy_ci95": wilson(sum(1 for t, p in answered if t == p), len(answered)),
            "accuracy_strict": _r(ratio(correct, n)),
            "accuracy_strict_ci95": wilson(correct, n),
            "correct": correct,
            "per_category": per_cat,
            "macro_avg": {"precision": avg("precision", False), "recall": avg("recall", False), "f1": avg("f1", False)},
            "weighted_avg": {"precision": avg("precision", True), "recall": avg("recall", True), "f1": avg("f1", True)},
            "confusion_matrix": cm,
            "truth_labels_outside_A_D": dict(other_truth),
        },
        "sub_cluster": {"accuracy_exact": flag_acc("sub_cluster_correct")["accuracy"],
                        "accuracy_normalized": _r(ratio(sum(sub_norm), len(sub_norm))),
                        "n": len(sub_norm)},
        "in_scope": flag_acc("in_scope_correct"),
        "adversarial": flag_acc("adversarial_correct"),
        "framework_ids": fw,
        "misclassified": errors,
    }


HEADLINE = "headline (not dev)"


def evaluate(rows: list[dict], split: str) -> dict:
    """Groups, in order: dev, heldout, unsplit (alerts the split was never drawn for, e.g. alerts added after
    assign_split.py ran: the loader leaves their split NULL and assign_splits() refuses to redraw), any other split
    value (reported, never silently dropped); then 'headline (not dev)' = every alert the prompt was NOT tuned on
    (heldout + unsplit + others), when that differs from heldout alone; then 'all'."""
    by_split = defaultdict(list)
    for r in rows:
        by_split[r["split"] or "unsplit"].append(r)
    order = ["dev", "heldout", "unsplit"] + sorted(k for k in by_split if k not in ("dev", "heldout", "unsplit"))
    present = [s for s in order if by_split.get(s)]
    not_dev = [s for s in present if s != "dev"]
    if split in ("dev", "heldout"):
        if not by_split.get(split):
            raise SystemExit(f"no scored replies in split '{split}' for the given run(s)")
        return {split: score(by_split[split])}
    if split == "headline":
        if not not_dev:
            raise SystemExit("no scored replies outside the dev split for the given run(s)")
        return {HEADLINE: score([r for s in not_dev for r in by_split[s]])}
    out = {s: score(by_split[s]) for s in present}
    if any(s != "heldout" for s in not_dev):          # otherwise the headline is just the held-out split
        out[HEADLINE] = score([r for s in not_dev for r in by_split[s]])
    if len(present) > 1:
        out["all"] = score([r for s in present for r in by_split[s]])
    return out


# --------------------------------------------------------------------------- output

def write_csvs(results: dict, base: Path) -> tuple[Path, Path]:
    cm_path = base.with_name(base.name + "_confusion.csv")
    with cm_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["split", "truth \\ predicted", *PRED_LABELS, "total"])
        for s, res in results.items():
            cm = res["category"]["confusion_matrix"]
            for t in TRUTH_LABELS:
                w.writerow([s, t, *[cm[t][p] for p in PRED_LABELS], sum(cm[t].values())])
    pc_path = base.with_name(base.name + "_per_category.csv")
    with pc_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["split", "category", "precision", "recall", "f1", "support"])
        for s, res in results.items():
            cat = res["category"]
            for c in TRUTH_LABELS:
                pc = cat["per_category"][c]
                w.writerow([s, c, pc["precision"], pc["recall"], pc["f1"], pc["support"]])
            for name in ("macro_avg", "weighted_avg"):
                a = cat[name]
                w.writerow([s, name, a["precision"], a["recall"], a["f1"], ""])
    return cm_path, pc_path


def fmt(x):
    return "  -  " if x is None else f"{x:.3f}"


def print_summary(results: dict, meta: dict) -> None:
    print(f"\nAccuracy evaluation  ({', '.join(meta['run_ids'])})")
    for rid, n in meta["unscored_replies"].items():
        print(f"  note: {n} replies of {rid} have no answer key (live alerts) and are not scored")
    for s, res in results.items():
        cat = res["category"]
        lo_hi = cat["accuracy_strict_ci95"]
        print(f"\n== {s}: {res['alerts']} alerts, {res['replies']} replies, valid JSON {fmt(res['valid_json_rate'])} ==")
        print(f"  category accuracy      {fmt(cat['accuracy'])}   strict {fmt(cat['accuracy_strict'])} "
              f"(95% CI {lo_hi[0]:.3f}-{lo_hi[1]:.3f})" if lo_hi else "")
        print(f"  {'':12}{'precision':>10}{'recall':>9}{'F1':>8}{'support':>9}")
        for c in TRUTH_LABELS:
            pc = cat["per_category"][c]
            print(f"  {c:12}{fmt(pc['precision']):>10}{fmt(pc['recall']):>9}{fmt(pc['f1']):>8}{pc['support']:>9}")
        for name in ("macro_avg", "weighted_avg"):
            a = cat[name]
            print(f"  {name:12}{fmt(a['precision']):>10}{fmt(a['recall']):>9}{fmt(a['f1']):>8}")
        print(f"  confusion (rows = truth, columns = predicted)")
        print("        " + "".join(f"{p[:9]:>10}" for p in PRED_LABELS))
        for t in TRUTH_LABELS:
            print(f"    {t:4}" + "".join(f"{cat['confusion_matrix'][t][p]:>10}" for p in PRED_LABELS))
        sc = res["sub_cluster"]
        print(f"  sub-cluster            exact {fmt(sc['accuracy_exact'])}  normalized {fmt(sc['accuracy_normalized'])}")
        print(f"  in-scope / adversarial {fmt(res['in_scope']['accuracy'])} / {fmt(res['adversarial']['accuracy'])}")
        for f, label in (("atlas", "ATLAS"), ("attack", "ATT&CK"), ("owasp_llm", "OWASP LLM")):
            v = res["framework_ids"][f]
            print(f"  {label:10} IDs  P {fmt(v['precision'])}  R {fmt(v['recall'])}  F1 {fmt(v['f1'])}  "
                  f"any-match {fmt(v['any_match'])}  (on {v['alerts_with_key_ids']} alerts; "
                  f"{v['alerts_skipped_no_key_ids']} with no key IDs skipped)")
        if res["misclassified"]:
            mis = ", ".join(f"{e['alert_id']} {e['truth']}->{e['predicted']}" for e in res["misclassified"][:12])
            more = f" (+{len(res['misclassified']) - 12} more)" if len(res["misclassified"]) > 12 else ""
            print(f"  misclassified: {mis}{more}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Classification Accuracy Harness (WBS 7.1). Read-only.")
    ap.add_argument("--db", required=True)
    ap.add_argument("--run-id", action="append", required=True,
                    help="mapper_results.run_id; repeat for several (e.g. the dev run and the held-out run)")
    ap.add_argument("--split", choices=["dev", "heldout", "headline", "all"], default="all",
                    help="all (default) = each split separately, the headline (every alert not in dev) and combined; "
                         "headline = only the alerts the prompt was not tuned on")
    ap.add_argument("--out", required=True, help="output path without extension, e.g. evaluation/accuracy_haiku_v6")
    a = ap.parse_args(argv)

    conn = connect_ro(a.db)
    try:
        rows, unscored = load(conn, a.run_id)
    finally:
        conn.close()
    if not rows:
        raise SystemExit("no replies with an answer key for the given run(s)")
    results = evaluate(rows, a.split)
    meta = {"generated_at": now_iso(), "version": VERSION, "db": str(Path(a.db).resolve()),
            "run_ids": a.run_id, "split": a.split,
            "models": sorted({r["model"] for r in rows}),
            "prompt_versions": sorted({r["prompt_version"] for r in rows if r["prompt_version"]}),
            "unscored_replies": unscored,
            "notes": ["Each reply is one prediction; repeats count separately.",
                      "Category accuracy is over valid replies; strict counts an unusable reply as wrong.",
                      "Per-category scores are one-vs-rest; an unusable reply is a miss for its true category.",
                      "Framework ID precision/recall are pooled over alerts (micro), on alerts whose key has IDs for that framework; revoked IDs mapped on both sides."]}
    base = Path(a.out)
    base.parent.mkdir(parents=True, exist_ok=True)
    js = base.with_name(base.name + ".json")
    js.write_text(json.dumps({"meta": meta, "results": results}, indent=2), encoding="utf-8")
    cm_path, pc_path = write_csvs(results, base)
    print_summary(results, meta)
    print(f"\nwritten: {js}, {cm_path}, {pc_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
