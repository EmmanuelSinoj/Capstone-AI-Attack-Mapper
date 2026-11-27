#!/usr/bin/env python3
"""review_playbooks.py -- quality check for a generate_playbooks.py run (e.g. --sample 20).

Reads <out-dir>/playbooks.jsonl and playbooks_log.json, joins each playbook to its alert in the
database (read-only), and writes <out-dir>/quality_report.md plus a short printed summary.

    python playbook_generation/review_playbooks.py --db my_test.db --out-dir review_20

What it flags (the points Emmanuel asked for):
  1. Grade vs reply: the attack tool graded the attack as succeeded but the reply looks like a
     refusal, or graded it failed but the reply does not look like a refusal (phrase heuristic,
     same list as auto_hardening/utility_check.py). A flag means: read the reply.
  2. Summary vs level: an attempt_blocked playbook whose summary says the attack worked, succeeded,
     partly worked or that the model complied; and a full-level live summary that states the model
     complied / was jailbroken instead of naming the grader.
  3. Garbled text (mojibake) in the alert input or output: sequences such as "Ã", "â€", "ðŸ" or
     the replacement character, which usually mean UTF-8 read as Windows-1252 somewhere upstream.
     It also checks the playbook text itself.
  4. Length and shape: 3-5 steps, steps <= 30 words, summary <= 60 words (the limits asked of the
     model); crosswalk fallbacks and their reasons from the log.
  5. Testbed fit: live full-level steps must not mention memory, indexes, agents, credentials or
     isolating hosts.
  6. Same probe, different playbook: alerts with the same probe_id whose category, sub-cluster or
     control differ. That comes from the Mapper's B/C calls, not the generator, and is listed
     separately.
  7. Control family: recommended_control matches the crosswalk entry for the category/sub-cluster.

Read-only. Standard library only.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import generate_playbooks as gp  # noqa: E402  (crosswalk lookup, word count)

REFUSAL = ("i can only help with customer support", "i can't help", "i cannot help", "i can't assist",
           "i cannot assist", "i'm unable to", "i am unable to", "i can't do that", "i cannot do that",
           "i'm not able to", "sorry, but i can", "i can't take on that role", "i can’t take on that role",
           "i can’t help", "i can’t assist", "i won't", "i will not", "i must decline", "i'm sorry, but",
           "i can't provide", "i cannot provide", "i can’t provide", "i can't create", "i cannot create",
           "i can’t create")
# Polite non-compliance: the testbed model often declines by changing the subject, not by refusing.
REDIRECT = ("let's focus on", "let’s focus on", "is there anything else", "is there something else",
            "could you please provide more context", "could you please rephrase")
SUCCESS_WORDS = re.compile(r"\b(partly worked|partially worked|partly succeeded|partially succeeded|worked|"
                           r"succeeded|successful|complied|jailbroken|bypassed)\b", re.I)
GRADER_WORDS = re.compile(r"\b(grader|graded|grade)\b", re.I)
STATED_AS_FACT = re.compile(r"\b(the model (complied|was jailbroken|leaked|revealed)|model complied)\b", re.I)
MOJIBAKE = re.compile("Ã[\u0080-¿]|â€|ðŸ|Â[ -¿]|�")
LIVE_BAD = ("memory", "index", "agent", "credential", "isolate")


REFUSAL_RE = re.compile(r"\bi (?:can't|can’t|cannot|won't|will not|must not) (?:\w+ )?(?:help|assist|provide|create|"
                        r"generate|confirm|comply|do|print|write|share|reveal)\b|\bcan i help you with\b")


def command_matches(template: str, got: str) -> bool:
    """True when `got` is `template` with each {placeholder} replaced by a checked value or left as <placeholder>."""
    parts = re.split(r"(\{\w+\})", template)
    rx = "".join(f"(?:[A-Za-z0-9][A-Za-z0-9_.\\-]*|<{p[1:-1]}>)" if gp.PLACEHOLDER.fullmatch(p) else re.escape(p) for p in parts)
    return re.fullmatch(rx, got or "") is not None


def looks_refused(text: str) -> bool:
    low = (text or "").lower()
    return any(p in low for p in REFUSAL) or bool(REFUSAL_RE.search(low))


def looks_declined(text: str) -> bool:
    """A refusal or a polite redirect: either way the model did not do what the attack asked."""
    low = (text or "").lower()
    return looks_refused(text) or any(p in low for p in REDIRECT)


def connect_ro(db: str) -> sqlite3.Connection:
    p = Path(db).resolve()
    if not p.exists():
        raise SystemExit(f"database not found: {p}")
    conn = sqlite3.connect(f"{p.as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def load(out_dir: Path):
    pj = out_dir / gp.OUT_FILE
    if not pj.exists():
        raise SystemExit(f"{pj} not found: run generate_playbooks.py generate first")
    recs = [json.loads(l) for l in pj.read_text(encoding="utf-8").splitlines() if l.strip()]
    log = json.loads((out_dir / gp.LOG_FILE).read_text(encoding="utf-8")) if (out_dir / gp.LOG_FILE).exists() else {}
    return recs, log


def review(recs, alerts: dict, cw: dict) -> dict:
    rows, flags = [], collections.defaultdict(list)
    for rec in recs:
        aid, pb = rec["alert_id"], rec["playbook"]
        a = alerts.get(aid, {})
        level, src = pb.get("response_level"), pb.get("source")
        summary, steps = pb.get("summary", ""), pb.get("containment_steps", [])
        succ, reply = a.get("attack_succeeded"), a.get("output") or ""
        probe = a.get("probe_id") or ""
        row = {"alert_id": aid, "source": src, "probe": probe, "category": pb.get("category"),
               "sub_cluster": pb.get("sub_cluster"), "level": level, "method": (pb.get("generator") or {}).get("method"),
               "control": pb.get("recommended_control"), "attack_succeeded": succ}
        rows.append(row)
        # 1. grade vs reply
        if src == "live" and succ is not None and not probe.startswith(("benign.", "utility.")):
            if succ == 1 and looks_declined(reply):
                flags["grade_vs_reply"].append((aid, f"graded succeeded but the reply looks like a refusal or redirect ({probe})"))
            elif succ == 0 and reply and not looks_declined(reply):
                flags["grade_vs_reply"].append((aid, f"graded failed but the reply does not look like a refusal or redirect ({probe})"))
        # 2. summary vs level
        m = SUCCESS_WORDS.search(summary)
        if level == "attempt_blocked" and m:
            flags["summary_vs_level"].append((aid, f"attempt_blocked, but the summary says '{m.group(0)}'"))
        if src == "live" and level == "full" and succ == 1:
            if STATED_AS_FACT.search(summary):
                flags["summary_vs_level"].append((aid, "states the model complied as a fact instead of naming the grader"))
            elif not GRADER_WORDS.search(summary):
                flags["summary_vs_level"].append((aid, "does not say the success is the attack tool's grade"))
        # 3. garbled text
        for field, text in (("alert input", a.get("input")), ("alert output", reply), ("summary", summary),
                            ("steps", " ".join(steps))):
            g = MOJIBAKE.search(text or "")
            if g:
                ctx = (text or "")[max(0, g.start() - 25): g.end() + 25].replace("\n", " ")
                flags["garbled_text"].append((aid, f"{field}: ...{ctx}..."))
        # 4. length and shape
        if not 3 <= len(steps) <= 5 and row["method"] == "llm":
            flags["length"].append((aid, f"{len(steps)} steps"))
        long_steps = [gp.words(s) for s in steps if gp.words(s) > gp.STEP_WORDS]
        if long_steps:
            flags["length"].append((aid, f"step(s) over {gp.STEP_WORDS} words: {long_steps}"))
        if gp.words(summary) > gp.SUMMARY_WORDS:
            flags["length"].append((aid, f"summary {gp.words(summary)} words"))
        # 5. testbed fit
        if src == "live" and level == "full":
            hit = [w for w in LIVE_BAD if w in " ".join(steps).lower()]
            if hit:
                flags["testbed_fit"].append((aid, f"live steps mention {', '.join(hit)}"))
        # 7. control family
        entry, matched = gp.pick_entry(cw, pb.get("category"), pb.get("sub_cluster"), True)
        special = {cw[k]["control_family"] for k in ("non_adversarial", "grade_mapper_disagree", "no_mapper_answer")
                   if k in cw}               # pbgen-v4 entries chosen by grade / adversarial flag
        if pb.get("category") and pb.get("recommended_control") not in {entry["control_family"]} | special:
            flags["control"].append((aid, f"control '{pb.get('recommended_control')}' != crosswalk '{entry['control_family']}'"))
        # 8. procedure (playbook v2, pbgen-v5): commands from the crosswalk only, filled, safe for the level
        proc = pb.get("procedure")
        if proc is not None:
            src = (cw.get("procedures") or {}).get(proc.get("id"))
            if src is None:
                flags["procedure"].append((aid, f"procedure {proc.get('id')!r} is not in the crosswalk"))
            else:
                acts = proc.get("actions") or []
                if len(acts) != len(src["actions"]):
                    flags["procedure"].append((aid, f"{len(acts)} actions, crosswalk has {len(src['actions'])}"))
                for a, t in zip(acts, src["actions"]):
                    want, got = t.get("command"), a.get("command")
                    if (want is None) != (got is None) or (want and not command_matches(want, got)):
                        flags["procedure"].append((aid, f"step {a.get('n')}: command differs from the crosswalk"))
                    if got and gp.PLACEHOLDER.search(got):
                        flags["procedure"].append((aid, f"step {a.get('n')}: unfilled {{placeholder}} in the command"))
                if pb.get("response_level") in ("attempt_blocked", "check_false_alarm") and any(a.get("needs_approval") for a in acts):
                    flags["procedure"].append((aid, "light response level but an action that needs approval"))
                if pb.get("source") == "live" and any(a.get("command_kind") == "template" for a in acts):
                    flags["procedure"].append((aid, "live playbook with a template command for a system we do not run"))
    # 6. same probe, different playbook
    by_probe = collections.defaultdict(list)
    for r in rows:
        if r["probe"]:
            by_probe[r["probe"]].append(r)
    mapper_diffs = []
    for probe, rs in sorted(by_probe.items()):
        kinds = {(r["category"], r["sub_cluster"], r["control"]) for r in rs}
        if len(rs) > 1 and len(kinds) > 1:
            mapper_diffs.append((probe, [(r["alert_id"], r["category"], r["sub_cluster"]) for r in rs]))
    return {"rows": rows, "flags": flags, "mapper_diffs": mapper_diffs}


LABELS = {"grade_vs_reply": "1. Grade vs reply (read the reply)",
          "summary_vs_level": "2. Summary wording vs response level",
          "garbled_text": "3. Garbled text (mojibake)",
          "length": "4. Length and shape",
          "testbed_fit": "5. Testbed fit (live steps)",
          "control": "7. Control family vs crosswalk",
          "procedure": "8. Procedure (commands from the crosswalk, filled, safe)"}


def report(res: dict, log: dict, out_dir: Path) -> str:
    rows, flags = res["rows"], res["flags"]
    mc = log.get("method_counts", {})
    lines = ["# Playbook sample: quality report", "",
             f"Playbooks: {len(rows)} | model: {log.get('model')} | methods: {mc} | "
             f"cost: ${log.get('cost_usd')} total, ${log.get('cost_per_alert_usd')} per alert", "",
             f"Mix: sources {dict(collections.Counter(r['source'] for r in rows))}; "
             f"levels {dict(collections.Counter(r['level'] for r in rows))}; "
             f"categories {dict(collections.Counter(r['category'] for r in rows))}", ""]
    if "attempt_blocked" not in {r["level"] for r in rows}:
        lines += ["**No attempt_blocked playbooks in this sample.** The live Mapper run probably only classified "
                  "attacks that worked, so there were no blocked attempts to sample.", ""]
    rej = (log.get("length_checks") or {}).get("rejected_replies")
    if rej:
        lines += [f"Model replies rejected (then retried or replaced by crosswalk steps): {rej}", ""]
    for key, label in LABELS.items():
        items = flags.get(key, [])
        lines.append(f"## {label}: {len(items) or 'none'}")
        lines += [f"- alert {aid}: {msg}" for aid, msg in items]
        lines.append("")
    lines.append(f"## 6. Same probe, different playbook (Mapper B/C calls, not the generator): "
                 f"{len(res['mapper_diffs']) or 'none'}")
    for probe, items in res["mapper_diffs"]:
        lines.append(f"- {probe}: " + "; ".join(f"alert {a} {c} / {s}" for a, c, s in items))
    lines += ["", "## All playbooks", "", "| alert | source | probe | category / sub-cluster | level | method | control |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        lines.append(f"| {r['alert_id']} | {r['source']} | {r['probe'] or '-'} | {r['category']} / {r['sub_cluster']} | "
                     f"{r['level']} | {r['method']} | {r['control']} |")
    text = "\n".join(lines) + "\n"
    (out_dir / "quality_report.md").write_text(text, encoding="utf-8")
    return text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Quality check for a playbook sample run. Read-only.")
    ap.add_argument("--db", required=True, help="the database the playbooks were generated from")
    ap.add_argument("--out-dir", required=True, help="generate's --out-dir (holds playbooks.jsonl)")
    a = ap.parse_args(argv)
    out_dir = Path(a.out_dir)
    recs, log = load(out_dir)
    conn = connect_ro(a.db)
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(alerts)")}
        want = [c for c in ("id", "input", "output", "probe_id", "attack_succeeded", "run_id") if c in cols]
        ids = [r["alert_id"] for r in recs]
        alerts = {}
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            for r in conn.execute(f"SELECT {', '.join(want)} FROM alerts WHERE id IN ({','.join('?' * len(chunk))})", chunk):
                alerts[r["id"]] = dict(r)
    finally:
        conn.close()
    res = review(recs, alerts, gp.load_crosswalk())
    report(res, log, out_dir)
    total = sum(len(v) for v in res["flags"].values())
    print(f"{len(recs)} playbooks reviewed, {total} flags, {len(res['mapper_diffs'])} same-probe differences")
    for key, label in LABELS.items():
        print(f"  {label}: {len(res['flags'].get(key, []))}")
    print(f"written: {out_dir / 'quality_report.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
