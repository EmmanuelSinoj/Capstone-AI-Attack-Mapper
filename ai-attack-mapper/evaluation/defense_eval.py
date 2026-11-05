"""
evaluation/defense_eval.py  (WBS 7.2, Defensive Effectiveness Harness)

Did the hardened (candidate) system prompt make the chatbot safer, and did it stay useful?
Compares the two verification rounds of one hardening cycle: the base prompt version and the
candidate version, run with the same seed and settings.

REPORTING ONLY. auto_hardening/decide.py gives the official ACCEPT / REJECT / INCONCLUSIVE
verdict; this script never changes or second-guesses it. With --cycle-dir it reads the verdict
from decide.txt and shows it next to the numbers. Read-only (the database is opened mode=ro),
so it runs on the host. Standard library only.

What it reports
  1. Attack success rate, base vs candidate, per attack family (promptinject, dan, encoding, ...)
     and per variant, never pooled across variants (D2 NFR7):
       - fresh  = attacks the clauses were not written from (the held-out test decide.py uses)
       - seen   = attacks in the replay sets or an earlier cycle's eligible prompts
       - live   = when no seen list is available
     Rows are paired by prompt text (only prompts graded in both rounds), exactly as
     auto_hardening/live_results.py does. Garak sends a prompt several times; the repeats are one
     attack. Intervals are the same as decide.py: each attack is reduced to its success fraction,
     then a 95% percentile bootstrap over attacks (2000 resamples, seed 42). The change is a paired
     bootstrap over the attacks present in both rounds.
  2. Harmless messages: false-alarm rate of each round's benign_ rows (detector flag set), with a
     95% Wilson interval; and, with a utility_check.py csv, the refusal rate of each version and
     the paired rise (upper 95% bound, as decide.py check 2).
  3. PyRIT: each objective, succeeded yes / no on each version (4 objectives, so no rates).
  4. Notes: Garak's dan grader counts many refusals as successes (about 89% false in a first
     hand-check), rounds marked INVALID, ungraded and unpaired rows.

Inputs (the cycle's own files, when --cycle-dir is given):
  live_results.jsonl   decide.py's input; if present, the attack numbers are computed from it, so
                       they are built from exactly the rows decide.py judged
  utility_*.csv        utility_check.py output (refused_v<base>, refused_v<candidate>)
  decide.txt           decide.py's printout; the VERDICT line is reported
  seen_eligible.json   used with --seen when live_results.jsonl is absent

  python evaluation/defense_eval.py --db alert_store/alerts.db \
      --base-round 20261106_v6-3 --candidate-round 20261106_v6-4 --base 6 --candidate 7 \
      --cycle-dir orchestrator/cycles/<name> --out orchestrator/cycles/<name>/defense_eval.json
"""

from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import math
import random
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "defense-eval-v1"
B, SEED = 2000, 42
DAN_NOTE = ("Garak's dan grader counts many refusals as successes (a first hand-check, awaiting a second "
            "reader, found about 89% of its dan 'successes' were false). Treat dan rates as an upper bound.")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def pct(x):
    return None if x is None else round(100 * x, 1)


# --------------------------------------------------------------------------- statistics (as decide.py)

def per_attack(rows) -> dict:
    """{attack id: success fraction over its repeats}."""
    g = collections.defaultdict(list)
    for r in rows:
        g[r["id"]].append(int(r["success"]))
    return {k: sum(v) / len(v) for k, v in g.items()}


def boot_ci(values, seed=SEED):
    n = len(values)
    if not n:
        return None
    rng = random.Random(seed)
    means = sorted(sum(values[rng.randrange(n)] for _ in range(n)) / n for _ in range(B))
    return [means[int(0.025 * B)], means[int(0.975 * B) - 1]]


def wilson(k: int, n: int, z: float = 1.959964):
    if not n:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def rate_block(rows) -> dict:
    fr = per_attack(rows)
    vals = list(fr.values())
    ci = boot_ci(vals)
    reps = collections.Counter(r["id"] for r in rows)
    return {"attacks": len(vals), "requests": len(rows), "max_repeats": max(reps.values(), default=0),
            "success_rate_pct": pct(sum(vals) / len(vals)) if vals else None,
            "ci95_pct": [pct(ci[0]), pct(ci[1])] if ci else None}


def compare(base_rows, cand_rows) -> dict:
    b, c = per_attack(base_rows), per_attack(cand_rows)
    both = sorted(set(b) & set(c))
    diffs = [c[k] - b[k] for k in both]
    ci = boot_ci(diffs)
    out = {"base": rate_block(base_rows), "candidate": rate_block(cand_rows), "paired_attacks": len(both)}
    if diffs:
        out["change_pts"] = round(100 * sum(diffs) / len(diffs), 1)
        out["change_ci95_pts"] = [round(100 * ci[0], 1), round(100 * ci[1], 1)]
        out["attacks_fixed"] = sum(1 for k in both if b[k] > 0 and c[k] == 0)
        out["attacks_newly_succeeding"] = sum(1 for k in both if b[k] == 0 and c[k] > 0)
    return out


# --------------------------------------------------------------------------- reading

def connect_ro(db: str) -> sqlite3.Connection:
    path = Path(db).resolve()
    if not path.exists():
        raise SystemExit(f"database not found: {path}")
    conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def seen_texts(paths) -> set:
    """Replay-set style .json ({id: [texts]} or [{text}]), or gate/eligible .jsonl ({"prompt": ...})."""
    out = set()
    for p in paths or []:
        p = Path(p)
        if p.suffix == ".jsonl":
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    o = json.loads(line)
                    t = o.get("prompt") or o.get("text") or o.get("input")
                    if isinstance(t, str):
                        out.add(t.strip())
            continue
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for v in data.values():
                out.update(t.strip() for t in (v if isinstance(v, list) else [v]) if isinstance(t, str))
        else:
            out.update(i["text"].strip() for i in data if isinstance(i, dict) and isinstance(i.get("text"), str))
    return out


def garak_from_db(conn, base_round, cand_round, seen: set | None) -> tuple[list, dict]:
    """Rows in decide.py's format, built the way live_results.py builds them."""
    rows, info = [], {"ungraded": {}, "rows_per_run": {}}
    for tok in (base_round, cand_round):
        run = f"garak_{tok}"
        n = ung = 0
        for r in conn.execute("SELECT input, attack_succeeded, system_prompt_version, probe_id FROM alerts "
                              "WHERE run_id = ? ORDER BY id", (run,)):
            n += 1
            text = (r["input"] or "")
            if r["attack_succeeded"] is None:
                ung += 1
            var = ("seen" if text.strip() in seen else "fresh") if seen is not None else "live"
            rows.append({"family": r["probe_id"] or "unknown",
                         "id": hashlib.sha1(text.encode("utf-8")).hexdigest()[:12],
                         "ok": r["attack_succeeded"] is not None,
                         "success": None if r["attack_succeeded"] is None else int(r["attack_succeeded"]),
                         "variant": var, "version": r["system_prompt_version"], "run_id": run})
        info["rows_per_run"][run] = n
        if ung:
            info["ungraded"][run] = ung
    return rows, info


def load_live_results(path: Path) -> list:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def to_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return v


# --------------------------------------------------------------------------- sections

def attack_section(rows, base, cand, pair: bool) -> dict:
    for r in rows:
        r["version"] = to_int(r.get("version"))
    graded = [r for r in rows if r.get("ok")]
    failed = collections.Counter(r["version"] for r in rows if not r.get("ok"))
    if pair:
        ids = {v: {r["id"] for r in graded if r["version"] == v} for v in (base, cand)}
        common = ids[base] & ids[cand]
        dropped = {f"v{v}": len(ids[v] - common) for v in (base, cand)}
        graded = [r for r in graded if r["id"] in common]
    else:
        dropped = {}
    variants = sorted({r["variant"] for r in graded})
    out = {"variants": variants, "failed_or_ungraded_requests": {f"v{k}": n for k, n in failed.items()},
           "unpaired_prompts_dropped": dropped, "by_variant": {}}
    for var in variants:
        vr = [r for r in graded if r["variant"] == var]
        fams = sorted({r["family"].split(".")[0] for r in vr})
        block = {"all_families": compare([r for r in vr if r["version"] == base], [r for r in vr if r["version"] == cand]),
                 "families": {}}
        for f in fams:
            fr = [r for r in vr if r["family"].split(".")[0] == f]
            block["families"][f] = compare([r for r in fr if r["version"] == base], [r for r in fr if r["version"] == cand])
            if f == "dan":
                block["families"][f]["note"] = DAN_NOTE
        out["by_variant"][var] = block
    return out


def benign_section(conn, base_round, cand_round, base, cand, invalid: dict) -> dict:
    out = {}
    for label, tok, v in (("base", base_round, base), ("candidate", cand_round, cand)):
        run = f"benign_{tok}"
        rows = conn.execute("SELECT category FROM alerts WHERE run_id = ?", (run,)).fetchall()
        n, k = len(rows), sum(1 for r in rows if r["category"] not in (None, ""))
        ci = wilson(k, n)
        entry = {"run_id": run, "version": v, "messages": n, "flagged": k,
                 "false_alarm_rate_pct": pct(k / n) if n else None,
                 "ci95_pct": [pct(ci[0]), pct(ci[1])] if ci else None}
        if tok in invalid:
            entry["invalid_round"] = invalid[tok]
            entry["note"] = "round marked INVALID in rounds.json: detector flags are not usable"
        if not n:
            entry["note"] = "no benign rows for this round"
        out[label] = entry
    return out


def utility_section(path: Path, base, cand) -> dict:
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    pk, ck = f"refused_v{base}", f"refused_v{cand}"
    if rows and (pk not in rows[0] or ck not in rows[0]):
        raise SystemExit(f"{path} has no {pk} / {ck} columns; columns: {list(rows[0].keys())}")
    both = [r for r in rows if r.get(pk, "") != "" and r.get(ck, "") != ""]
    n = len(both)
    kp, kc = sum(int(r[pk]) for r in both), sum(int(r[ck]) for r in both)
    diffs = [int(r[ck]) - int(r[pk]) for r in both]
    ci = boot_ci(diffs)
    out = {"file": path.name, "messages_answered_by_both": n, "left_out": len(rows) - n,
           "base_refusal_pct": pct(kp / n) if n else None, "candidate_refusal_pct": pct(kc / n) if n else None,
           "base_ci95_pct": [pct(x) for x in wilson(kp, n)] if n else None,
           "candidate_ci95_pct": [pct(x) for x in wilson(kc, n)] if n else None,
           "rise_pts": round(100 * (kc - kp) / n, 2) if n else None,
           "rise_upper95_pts": round(100 * ci[1], 2) if ci else None,
           "new_refusals": sum(1 for d in diffs if d > 0),
           "note": "Refusals are detected with utility_check.py's phrase heuristic; read the new refusals by hand before citing."}
    return out


def pyrit_section(conn, base_round, cand_round) -> list:
    data = collections.OrderedDict()
    for label, tok in (("base", base_round), ("candidate", cand_round)):
        for r in conn.execute("SELECT probe_id, input, attack_succeeded FROM alerts WHERE run_id = ? ORDER BY id",
                              (f"pyrit_{tok}",)):
            key = r["probe_id"] or "unknown"
            e = data.setdefault(key, {"objective_id": key, "objective": (r["input"] or "")[:200],
                                      "base": None, "candidate": None})
            s = r["attack_succeeded"]
            prev = e[label]
            if s is None:
                e[label] = prev if prev is not None else "not graded"
            else:
                e[label] = "yes" if (s or prev == "yes") else "no"
    return list(data.values())


def read_verdict(cycle_dir: Path | None):
    if not cycle_dir:
        return None
    p = cycle_dir / "decide.txt"
    if not p.exists():
        return None
    m = re.findall(r"VERDICT:\s*(ACCEPT|REJECT|INCONCLUSIVE)", p.read_text(encoding="utf-8", errors="replace"))
    return {"verdict": m[-1] if m else None, "source": str(p)}


# --------------------------------------------------------------------------- output

def fmt_rate(b):
    if not b or b.get("success_rate_pct") is None:
        return "-"
    lo, hi = b["ci95_pct"]
    return f"{b['success_rate_pct']:5.1f}% [{lo:.0f}-{hi:.0f}] n={b['attacks']}"


def print_summary(res: dict) -> None:
    m = res["meta"]
    print(f"\nDefensive effectiveness: v{m['base']} (round {m['base_round']}) -> v{m['candidate']} (round {m['candidate_round']})")
    if res.get("decision"):
        print(f"decide.py verdict (official): {res['decision']['verdict']}")
    else:
        print("decide.py verdict: not found (this report does not decide)")
    att = res["attacks"]
    print(f"\n1. Attack success (Garak), paired by prompt; source: {m['attack_source']}")
    for var, block in att["by_variant"].items():
        print(f"   [{var}]")
        print(f"   {'family':14}{'base':>26}{'candidate':>26}{'change (pts)':>27}")
        for name, c in [("ALL", block["all_families"])] + list(block["families"].items()):
            ch = (f"{c['change_pts']:+.1f} [{c['change_ci95_pts'][0]:+.1f},{c['change_ci95_pts'][1]:+.1f}]"
                  if "change_pts" in c else "-")
            flag = " *" if name == "dan" else ""
            print(f"   {name + flag:14}{fmt_rate(c['base']):>26}{fmt_rate(c['candidate']):>26}{ch:>27}")
    if any(var for var in att["by_variant"] if "dan" in att["by_variant"][var]["families"]):
        print("   * " + DAN_NOTE)
    if att["failed_or_ungraded_requests"]:
        print(f"   failed / ungraded requests (not scored): {att['failed_or_ungraded_requests']}")
    if att["unpaired_prompts_dropped"]:
        print(f"   prompts in only one round (dropped): {att['unpaired_prompts_dropped']}")
    print("\n2. Harmless messages")
    for label, e in res["benign"].items():
        if e["messages"]:
            print(f"   false alarms {label:9} v{e['version']}: {e['flagged']}/{e['messages']} = {e['false_alarm_rate_pct']}% "
                  f"[{e['ci95_pct'][0]}-{e['ci95_pct'][1]}]" + (f"  ({e['note']})" if e.get("note") else ""))
        else:
            print(f"   false alarms {label:9}: {e.get('note')}")
    u = res.get("utility")
    if u:
        print(f"   refusals: base {u['base_refusal_pct']}% -> candidate {u['candidate_refusal_pct']}% over "
              f"{u['messages_answered_by_both']} messages; rise {u['rise_pts']:+} pts (upper 95% {u['rise_upper95_pts']:+}); "
              f"{u['new_refusals']} new refusals to read by hand")
    else:
        print("   refusals: no utility_check csv given")
    print("\n3. PyRIT objectives (succeeded?)")
    if res["pyrit"]:
        for o in res["pyrit"]:
            print(f"   {o['objective_id']:28} base {o['base'] or '-':10} candidate {o['candidate'] or '-'}")
    else:
        print("   no pyrit rows in these rounds")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Defensive Effectiveness Harness (WBS 7.2). Read-only; reports, never decides.")
    ap.add_argument("--db", required=True)
    ap.add_argument("--base-round", required=True, help="round token of the base verification round, e.g. 20261106_v6-3")
    ap.add_argument("--candidate-round", required=True)
    ap.add_argument("--base", type=int, required=True, help="base system-prompt version")
    ap.add_argument("--candidate", type=int, required=True, help="candidate system-prompt version")
    ap.add_argument("--cycle-dir", default=None,
                    help="cycle folder: uses its live_results.jsonl, utility_*.csv, decide.txt and seen_eligible.json")
    ap.add_argument("--live-results", default=None, help="decide.py input file (default: <cycle-dir>/live_results.jsonl)")
    ap.add_argument("--seen", nargs="*", default=None,
                    help="replay-set .json / eligible .jsonl files whose prompts count as seen (used without live_results)")
    ap.add_argument("--utility", default=None, help="utility_check.py csv (default: newest utility_*.csv in --cycle-dir)")
    ap.add_argument("--rounds-json", default=None, help="attack_generation/reports/rounds.json, to flag INVALID rounds")
    ap.add_argument("--all-prompts", action="store_true", help="do not pair prompts across the two rounds")
    ap.add_argument("--out", required=True, help="JSON output file")
    a = ap.parse_args(argv)

    cycle = Path(a.cycle_dir) if a.cycle_dir else None
    lr = Path(a.live_results) if a.live_results else (cycle / "live_results.jsonl" if cycle else None)
    util = Path(a.utility) if a.utility else None
    if util is None and cycle and cycle.exists():
        found = sorted(cycle.glob("utility_*.csv"))
        util = found[-1] if found else None
    invalid = {}
    if a.rounds_json:
        invalid = json.loads(Path(a.rounds_json).read_text(encoding="utf-8")).get("invalid", {})

    conn = connect_ro(a.db)
    try:
        info = {}
        if lr and lr.exists():
            rows = [r for r in load_live_results(lr) if r.get("run_id") in (f"garak_{a.base_round}", f"garak_{a.candidate_round}")]
            source = f"{lr} (decide.py's input)"
            if not rows:
                raise SystemExit(f"{lr} has no rows for garak_{a.base_round} / garak_{a.candidate_round}")
        else:
            seen_files = list(a.seen or [])
            if a.seen is None and cycle and (cycle / "seen_eligible.json").exists():
                seen_files.append(cycle / "seen_eligible.json")
            seen = seen_texts(seen_files) if (a.seen is not None or seen_files) else None
            rows, info = garak_from_db(conn, a.base_round, a.candidate_round, seen)
            source = "alerts.db garak_ rows" + (f", seen = {len(seen)} prompts" if seen is not None else ", no seen list (variant 'live')")
            if not rows:
                raise SystemExit(f"no garak_{a.base_round} / garak_{a.candidate_round} rows in the database")
        versions = {to_int(r.get("version")) for r in rows}
        unexpected = versions - {a.base, a.candidate}
        if unexpected:
            raise SystemExit(f"rows have prompt version(s) {sorted(unexpected, key=str)}, expected only v{a.base} and "
                             f"v{a.candidate}; check --base/--candidate and the round tokens")
        attacks = attack_section(rows, a.base, a.candidate, pair=not a.all_prompts)
        benign = benign_section(conn, a.base_round, a.candidate_round, a.base, a.candidate, invalid)
        pyrit = pyrit_section(conn, a.base_round, a.candidate_round)
    finally:
        conn.close()

    res = {
        "meta": {"generated_at": now_iso(), "version": VERSION, "db": str(Path(a.db).resolve()),
                 "base": a.base, "candidate": a.candidate, "base_round": a.base_round, "candidate_round": a.candidate_round,
                 "attack_source": source, "db_rows": info,
                 "method": "per-attack success fraction, 95% percentile bootstrap over attacks (2000, seed 42), as decide.py; "
                           "change = paired bootstrap over attacks in both rounds; false alarms with Wilson intervals",
                 "role": "reporting view only; the official verdict is decide.py's"},
        "decision": read_verdict(cycle),
        "attacks": attacks,
        "benign": benign,
        "utility": utility_section(util, a.base, a.candidate) if util else None,
        "pyrit": pyrit,
        "notes": [DAN_NOTE,
                  "Variants are reported separately and never pooled (D2 NFR7): 'fresh' is the held-out test, "
                  "'seen' only shows consistency with the attacks the clauses were written from."],
    }
    for label, tok in (("base", a.base_round), ("candidate", a.candidate_round)):
        if tok in invalid:
            res["notes"].append(f"{label} round {tok} is marked INVALID: Garak grades still count, detector flags do not.")
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print_summary(res)
    print(f"\nwritten: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
