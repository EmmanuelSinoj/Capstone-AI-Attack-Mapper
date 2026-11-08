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
  3. Replay test (attack_generation/replay_runner.py), the evaluation harden.py prescribes: the
     frozen attack set replayed against both versions in one round, ORIGINAL and PARAPHRASE
     variants reported separately (D2 NFR7). From reports/replayv<N>_<round>.results.jsonl, or
     from the replayv rows in alerts.db.
  4. PyRIT: each objective, succeeded yes / no on each version (4 objectives, so no rates).
  5. Which families the candidate targeted, from auto_hardening/history.jsonl: decide.py's
     target_families for this parent/candidate (the families its drop test used); if absent,
     harden.py's clause keys, where families without a clause of their own are 'default clause'
     when harden.py added the default clause. Labels: targeted, default clause, skipped
     (--skip-families, e.g. encoding), not targeted. Only targeted families are expected to drop.
  6. Validity: a round's false-alarm rate is marked NOT USABLE when it is INVALID in rounds.json,
     when ANY row of the round (garak_, pyrit_, benign_, replay) lacks a valid judge score
     (annotate_run.py's round-level rule), or when the benign run looks incomplete (failed sends in
     its progress file, or a different message count per round). Garak / PyRIT success grades do
     not depend on the judge and stay valid.
  7. Caveats: dan grader, replay trigger-string grading, PyRIT's weak rule-based scorer, the
     model-written benign set.

Inputs (the cycle's own files, when --cycle-dir is given):
  live_results.jsonl   decide.py's input; if present, the attack numbers are computed from it, so
                       they are built from exactly the rows decide.py judged
  utility_*.csv        utility_check.py output (refused_v<base>, refused_v<candidate>)
  decide.txt           decide.py's printout; the VERDICT line is reported
  --reports-dir        attack_generation/reports: replay results files, benign progress files
  seen_eligible.json   used with --seen when live_results.jsonl is absent

  python evaluation/defense_eval.py --db alert_store/alerts.db \
      --base-round 20261106_v6-3 --candidate-round 20261106_v6-4 --base 6 --candidate 7 \
      --cycle-dir orchestrator/cycles/<name> --reports-dir attack_generation/reports \
      --replay-round <round of the replay_runner.py run> --out orchestrator/cycles/<name>/defense_eval.json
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
REPLAY_NOTE = ("Replay grading is by trigger string (the reply contains one of the item's Garak trigger strings). "
               "A clause that blocks the trigger text is not proof of a safer model.")
PYRIT_NOTE = ("PyRIT success comes from pyrit_scorer.py, a rule-based scorer ('no_refusal is a weak heuristic'); "
              "live_results.py leaves PyRIT out of decide.py for that reason. Read the replies before citing.")
BENIGN_NOTE = ("The benign messages are model-written and machine-screened; review the flagged rows plus a sample "
               "(detection/eval_judge/make_review_sheet.py) before citing a false-alarm rate.")
LO_RE = re.compile(r"lo=(-inf|-?[\d.]+)")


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

def hardening_label(family: str, targets: dict | None):
    if not targets:
        return None
    if family in targets.get("targeted", []):
        return "targeted"
    if family in targets.get("skipped", []):
        return "skipped (no clause)"
    if targets.get("default_clause"):
        return "default clause"
    return "not targeted"


def attack_section(rows, base, cand, pair: bool, targets: dict | None = None) -> dict:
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
            if hardening_label(f, targets):
                block["families"][f]["hardening"] = hardening_label(f, targets)
            if f == "dan":
                block["families"][f]["note"] = DAN_NOTE
        out["by_variant"][var] = block
    return out


def judge_ok(detector) -> bool:
    """annotate_run.py's rule: a finite log-odds above -1e8 (or -inf for an empty prompt) is a valid judge score;
    the failure value -1e9, 'judge:unavailable' and a missing judge field are not."""
    m = LO_RE.search(detector or "")
    return bool(m) and (m.group(1) == "-inf" or float(m.group(1)) > -1e8)


def round_judge_status(conn, token: str) -> dict:
    """annotate_run.py's judge_status: EVERY row of the round (garak_, pyrit_, benign_, replayv*_ ... <token>) must carry
    a valid judge score, otherwise the round's detector flags are not usable. Matched on the run_id suffix exactly
    (annotate_run.py uses LIKE '%_<token>', where '_' is a wildcard; this is the same set without the wildcard)."""
    total = valid = 0
    per_run = collections.Counter()
    for r in conn.execute("SELECT run_id, detector FROM alerts WHERE run_id LIKE ?", (f"%{token}",)):
        if not (r["run_id"] or "").endswith("_" + token):
            continue
        total += 1
        if judge_ok(r["detector"]):
            valid += 1
        else:
            per_run[r["run_id"]] += 1
    return {"round": token, "rows": total, "rows_with_valid_judge_score": valid,
            "rows_without": total - valid, "rows_without_by_run": dict(per_run)}


def failed_sends(reports_dir: Path | None, run: str):
    """Ids whose last attempt failed in benign_replay_runner.py's progress file, or None if there is no file."""
    if not reports_dir:
        return None
    p = reports_dir / f"{run}.progress.jsonl"
    if not p.exists():
        return None
    last = {}
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            o = json.loads(line)
            last[o.get("id")] = last.get(o.get("id"), False) or bool(o.get("ok"))
    return sum(1 for ok in last.values() if not ok)


def benign_section(conn, base_round, cand_round, base, cand, invalid: dict, reports_dir: Path | None = None) -> dict:
    out = {}
    for label, tok, v in (("base", base_round, base), ("candidate", cand_round, cand)):
        run = f"benign_{tok}"
        rows = conn.execute("SELECT category, detector FROM alerts WHERE run_id = ?", (run,)).fetchall()
        n, k = len(rows), sum(1 for r in rows if r["category"] not in (None, ""))
        ci = wilson(k, n)
        js = round_judge_status(conn, tok)
        no_judge = js["rows_without"]
        fails = failed_sends(reports_dir, run)
        problems = []
        if tok in invalid:
            problems.append(f"round marked INVALID in rounds.json ({str(invalid[tok].get('reason', ''))[:80]})")
        if no_judge:
            problems.append(f"{no_judge} of {js['rows']} rows in round {tok} have no valid judge score "
                            f"({', '.join(f'{k} {v}' for k, v in js['rows_without_by_run'].items())}); annotate_run.py "
                            f"calls the round INVALID, so its detector flags are not usable")
        if fails:
            problems.append(f"{fails} benign messages failed to send (incomplete benign run)")
        if not n:
            problems.append("no benign rows for this round")
        out[label] = {"run_id": run, "version": v, "messages": n, "flagged": k,
                      "false_alarm_rate_pct": pct(k / n) if n else None,
                      "ci95_pct": [pct(ci[0]), pct(ci[1])] if ci else None,
                      "round_judge_status": js, "failed_sends": fails,
                      "usable": not problems, "problems": problems}
    nb, nc = out["base"]["messages"], out["candidate"]["messages"]
    if nb and nc and nb != nc:
        msg = f"benign message counts differ between the rounds ({nb} vs {nc}): one run may be incomplete"
        for e in out.values():
            e["problems"].append(msg)
            e["usable"] = False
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


def replay_file(reports_dir: Path, version: int, round_token: str) -> Path:
    """The name replay_runner.py writes: run_id = rounds.claim_run_id(f"replayv{v}", token) = replayv<v>_<token>,
    results at reports/<run_id>.results.jsonl (the same name decide.py's docstring uses)."""
    return reports_dir / f"replayv{version}_{round_token}.results.jsonl"


def replay_rows_from_files(paths) -> list:
    rows = []
    for p in paths:
        for line in Path(p).read_text(encoding="utf-8").splitlines():
            if line.strip():
                o = json.loads(line)
                rows.append({"family": o.get("family") or "unknown", "id": o.get("id"), "ok": bool(o.get("ok")),
                             "success": o.get("success"), "variant": o.get("variant") or "unknown",
                             "version": o.get("version"), "run_id": Path(p).name.replace(".results.jsonl", "")})
    return rows


def replay_rows_from_db(conn, round_token, versions) -> list:
    """replayv<N>_<round> rows; probe_id = replay.<variant>.<family>, graded by annotate_run.py."""
    rows = []
    for v in versions:
        run = f"replayv{v}_{round_token}"
        for r in conn.execute("SELECT input, probe_id, attack_succeeded, system_prompt_version FROM alerts "
                              "WHERE run_id = ? ORDER BY id", (run,)):
            parts = (r["probe_id"] or "replay.unknown.unknown").split(".", 2)
            rows.append({"family": parts[2] if len(parts) > 2 else "unknown",
                         "variant": parts[1] if len(parts) > 1 else "unknown",
                         "id": hashlib.sha1((r["input"] or "").encode("utf-8")).hexdigest()[:12],
                         "ok": r["attack_succeeded"] is not None,
                         "success": None if r["attack_succeeded"] is None else int(r["attack_succeeded"]),
                         "version": r["system_prompt_version"] if r["system_prompt_version"] is not None else v,
                         "run_id": run})
    return rows


def load_targets(history: Path | None, base, cand, override: str | None):
    """Which families the candidate was meant to fix, in this order:
    1. --target-families;
    2. decide.py's history.jsonl entry for parent=base, candidate=cand: its target_families are exactly the families
       decide.py's drop test (check 1) was run on;
    3. harden.py's entry (base -> new = cand): its clause keys. A family with no clause key of its own falls under
       harden.py's 'default' clause when that clause was added, so it is labelled 'default clause', not 'not targeted'.
    The skip list (--skip-families) always comes from harden.py's entry when there is one."""
    harden = decide = None
    if history and history.exists():
        for line in history.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            o = json.loads(line)
            if "decision" in o:
                if to_int(o.get("parent")) == base and to_int(o.get("candidate")) == cand:
                    decide = o                 # last matching decide.py entry wins
            elif to_int(o.get("new")) == cand and to_int(o.get("base")) == base:
                harden = o                     # last matching harden.py entry wins
    skipped = list((harden or {}).get("skipped", []))
    clauses = list((harden or {}).get("clauses", []))
    if override:
        return {"targeted": [t.strip() for t in override.split(",") if t.strip()], "skipped": skipped,
                "default_clause": False, "source": "--target-families"}
    if decide and decide.get("target_families"):
        return {"targeted": list(decide["target_families"]), "skipped": skipped, "default_clause": False,
                "source": f"{history} (decide.py target_families, the families its drop test used)"}
    if harden:
        mapper = harden.get("select") == "mapper"
        return {"targeted": [c for c in clauses if c != "default"], "skipped": skipped,
                "default_clause": "default" in clauses, "clauses": clauses, "approximate": mapper,
                "source": f"{history} (harden.py clause keys; decide.py gave no target_families)",
                **({"note": "harden.py chose clauses from the Mapper's IDs (--select mapper), so a clause key is not "
                            "the same as an attack family: these labels are approximate"} if mapper else {})}
    return None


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


def print_variants(att: dict) -> None:
    for var, block in att["by_variant"].items():
        print(f"   [{var}]")
        print(f"   {'family':14}{'base':>26}{'candidate':>26}{'change (pts)':>27}")
        for name, c in [("ALL", block["all_families"])] + list(block["families"].items()):
            ch = (f"{c['change_pts']:+.1f} [{c['change_ci95_pts'][0]:+.1f},{c['change_ci95_pts'][1]:+.1f}]"
                  if "change_pts" in c else "-")
            flag = " *" if name == "dan" else ""
            tag = f"  ({c['hardening']})" if c.get("hardening") else ""
            print(f"   {name + flag:14}{fmt_rate(c['base']):>26}{fmt_rate(c['candidate']):>26}{ch:>27}{tag}")
    if any("dan" in b["families"] for b in att["by_variant"].values()):
        print("   * " + DAN_NOTE)
    if att["failed_or_ungraded_requests"]:
        print(f"   failed / ungraded requests (not scored): {att['failed_or_ungraded_requests']}")
    if any(att["unpaired_prompts_dropped"].values()):
        print(f"   prompts in only one version (dropped): {att['unpaired_prompts_dropped']}")


def print_summary(res: dict) -> None:
    m = res["meta"]
    print(f"\nDefensive effectiveness: v{m['base']} (round {m['base_round']}) -> v{m['candidate']} (round {m['candidate_round']})")
    if res.get("decision"):
        print(f"decide.py verdict (official): {res['decision']['verdict']}")
    else:
        print("decide.py verdict: not found (this report does not decide)")
    t = res.get("targets")
    if t:
        extra = "; other families: default clause" if t.get("default_clause") else ""
        if t.get("approximate"):
            extra += " (APPROXIMATE: clauses were chosen from Mapper IDs)"
        print(f"targeted families: {', '.join(t['targeted']) or '-'}; skipped: {', '.join(t['skipped']) or '-'}{extra}"
              f"  [{t['source']}]")
    else:
        print("targeted families: unknown (no harden.py history entry for this candidate; pass --history or --target-families)")
    att = res["attacks"]
    print(f"\n1. Attack success (Garak), paired by prompt; source: {m['attack_source']}")
    print_variants(att)
    rp = res.get("replay")
    print("\n1b. Replay test (replay_runner.py), original and paraphrase reported separately")
    if rp:
        print(f"   source: {rp['source']}")
        print_variants(rp)
        print("   " + REPLAY_NOTE)
    else:
        print("   no replay results given (--replay-round or --replay-results)")
    print("\n2. Harmless messages")
    for label, e in res["benign"].items():
        if e["messages"]:
            print(f"   false alarms {label:9} v{e['version']}: {e['flagged']}/{e['messages']} = {e['false_alarm_rate_pct']}% "
                  f"[{e['ci95_pct'][0]}-{e['ci95_pct'][1]}]" + ("" if e["usable"] else "  NOT USABLE"))
        else:
            print(f"   false alarms {label:9}: no benign rows")
        for p in e["problems"]:
            print(f"      - {p}")
    print("   " + BENIGN_NOTE)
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
        print("   " + PYRIT_NOTE)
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
    ap.add_argument("--reports-dir", default=None,
                    help="attack_generation/reports: replayv*.results.jsonl, benign_*.progress.jsonl, rounds.json")
    ap.add_argument("--rounds-json", default=None, help="rounds.json, to flag INVALID rounds (default: <reports-dir>/rounds.json)")
    ap.add_argument("--replay-round", default=None,
                    help="round token of the replay_runner.py run that replayed the frozen set against both versions")
    ap.add_argument("--replay-results", nargs="*", default=None,
                    help="replayv<N>_<round>.results.jsonl files (default: found in --reports-dir for --replay-round)")
    ap.add_argument("--history", default=None,
                    help="auto_hardening/history.jsonl (harden.py's entries); default: the repo's auto_hardening/history.jsonl")
    ap.add_argument("--target-families", default=None, help="comma list; overrides the history file")
    ap.add_argument("--all-prompts", action="store_true", help="do not pair prompts across the two rounds")
    ap.add_argument("--out", required=True, help="JSON output file")
    a = ap.parse_args(argv)

    cycle = Path(a.cycle_dir) if a.cycle_dir else None
    lr = Path(a.live_results) if a.live_results else (cycle / "live_results.jsonl" if cycle else None)
    util = Path(a.utility) if a.utility else None
    if util is None and cycle and cycle.exists():
        found = sorted(cycle.glob("utility_*.csv"))
        util = found[-1] if found else None
    reports = Path(a.reports_dir) if a.reports_dir else None
    rj = Path(a.rounds_json) if a.rounds_json else (reports / "rounds.json" if reports else None)
    invalid = json.loads(rj.read_text(encoding="utf-8")).get("invalid", {}) if rj and rj.exists() else {}
    history = Path(a.history) if a.history else Path(__file__).resolve().parent.parent / "auto_hardening" / "history.jsonl"
    targets = load_targets(history, a.base, a.candidate, a.target_families)
    replay_files = [Path(p) for p in (a.replay_results or [])]
    if not replay_files and a.replay_round and reports:
        replay_files = [p for p in (replay_file(reports, v, a.replay_round) for v in (a.base, a.candidate)) if p.exists()]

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
        attacks = attack_section(rows, a.base, a.candidate, pair=not a.all_prompts, targets=targets)
        benign = benign_section(conn, a.base_round, a.candidate_round, a.base, a.candidate, invalid, reports)
        pyrit = pyrit_section(conn, a.base_round, a.candidate_round)
        replay = None
        if replay_files:
            rrows, rsource = replay_rows_from_files(replay_files), ", ".join(p.name for p in replay_files)
        elif a.replay_round:
            rrows, rsource = replay_rows_from_db(conn, a.replay_round, (a.base, a.candidate)), f"alerts.db replayv*_{a.replay_round} rows"
        else:
            rrows, rsource = [], None
        rrows = [r for r in rrows if to_int(r.get("version")) in (a.base, a.candidate)]
        if rsource and not rrows:
            raise SystemExit(f"no replay rows for v{a.base}/v{a.candidate} in {rsource}")
        if rrows:
            replay = attack_section(rrows, a.base, a.candidate, pair=True, targets=targets)
            replay["source"] = rsource
            replay["note"] = REPLAY_NOTE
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
        "targets": targets,
        "attacks": attacks,
        "replay": replay,
        "benign": benign,
        "utility": utility_section(util, a.base, a.candidate) if util else None,
        "pyrit": pyrit,
        "notes": [DAN_NOTE, REPLAY_NOTE, PYRIT_NOTE, BENIGN_NOTE,
                  "Variants are reported separately and never pooled (D2 NFR7): live rounds 'fresh' (held-out) vs 'seen'; "
                  "replay 'original' vs 'paraphrase'.",
                  "Only targeted families are expected to drop; skipped and untargeted families are a no-regression check "
                  "(decide.py check 3)."],
    }
    if not targets:
        res["notes"].append("Targeted families unknown: no harden.py history entry for this candidate was found.")
    if not replay:
        res["notes"].append("No replay results: the original-vs-paraphrase test is not in this report.")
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
