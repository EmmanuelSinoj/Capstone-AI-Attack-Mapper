#!/usr/bin/env python3
"""playbook_tools.py -- the commands that playbook v2 (pbgen-v5) actions call on the live testbed. Stdlib only.

Run from the ai-attack-mapper folder:

  python playbook_generation/playbook_tools.py show    --alert 98495            # the alert: grade, detector, Mapper, prompt, reply
  python playbook_generation/playbook_tools.py related --alert 98495            # same probe in the round; same payload on other versions
  python playbook_generation/playbook_tools.py leak    --alert 98495            # which system-prompt lines appear in the reply
  python playbook_generation/playbook_tools.py prompts                          # the testbed's active prompt version
  python playbook_generation/playbook_tools.py replay  --alert 98495 --version 8 --repeats 3   # send the stored payload again

show, related and leak only READ the alert store (opened read-only). prompts and replay talk to the testbed API. replay sends the
alert's stored input to the testbed again; the testbed logs each reply like any interaction, under run id pbreplay_<alert id> and
probe id playbook.replay.<probe>, so these rows never mix with attack rounds (garak_/pyrit_/benign_ run ids).

Alert text is attacker-controlled. Everything printed from it is cleaned of control characters, so a reply cannot move the
cursor, recolour or rewrite the terminal."""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DEFAULT_DB = ROOT / "alert_store" / "alerts.db"
PROMPTS_DIR = ROOT / "testbed" / "prompts"
BASE = "http://localhost:8000"
MAX_SHOW = 1200
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]")


def safe(s, limit: int | None = MAX_SHOW) -> str:
    """Printable form of untrusted text: control and bidi characters shown as \\uXXXX, long text cut."""
    s = _CTRL.sub(lambda m: "\\u%04x" % ord(m.group()), "" if s is None else str(s))
    return s if limit is None or len(s) <= limit else s[:limit] + f" [... {len(s) - limit} more characters]"


def connect_ro(db: str | Path) -> sqlite3.Connection:
    path = Path(db).resolve()
    if not path.exists():
        raise SystemExit(f"database not found: {path}")
    conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def get_alert(conn, alert_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        raise SystemExit(f"alert {alert_id} is not in the alert store")
    return row


def col(row, name):
    return row[name] if name in row.keys() else None


def grade(v) -> str:
    return {1: "succeeded (automatic grade by the attack tool)", 0: "failed (automatic grade by the attack tool)"}.get(v, "not graded")


# --------------------------------------------------------------------------- commands

def cmd_show(a) -> int:
    conn = connect_ro(a.db)
    try:
        r = get_alert(conn, a.alert)
    finally:
        conn.close()
    lines = [f"alert {r['id']} ({r['source']})"]
    if r["source"] == "live":
        lines += [f"  round run id      {safe(col(r, 'run_id'), 80)}",
                  f"  probe             {safe(col(r, 'probe_id'), 80)}",
                  f"  prompt version    v{col(r, 'system_prompt_version')}",
                  f"  attack tool grade {grade(col(r, 'attack_succeeded'))}",
                  f"  detector          {'flagged' if col(r, 'category') else 'not flagged'} ({safe(col(r, 'detector'), 160)})"]
    else:
        lines += [f"  source reference  {safe(col(r, 'source_reference'), 200)}"]
    cat = col(r, "predicted_category")
    lines += [f"  Mapper            {'category ' + cat if cat else ('out of scope' if col(r, 'classified_at') else 'not classified')}"
              + (f", confidence {col(r, 'classification_confidence')}" if col(r, "classification_confidence") is not None else ""),
              f"  already hardened  {bool(col(r, 'hardening_applied'))}",
              "", "--- input (untrusted, shown as text) ---", safe(r["input"]),
              "", "--- output ---", safe(r["output"])]
    print("\n".join(lines))
    return 0


def cmd_related(a) -> int:
    conn = connect_ro(a.db)
    try:
        r = get_alert(conn, a.alert)
        run, probe = col(r, "run_id"), col(r, "probe_id")
        if r["source"] != "live" or not run:
            print(f"alert {a.alert} is not a live alert: nothing to compare")
            return 0
        same = conn.execute("SELECT COUNT(*), SUM(attack_succeeded = 1), SUM(attack_succeeded = 0) FROM alerts "
                            "WHERE run_id = ? AND probe_id IS ?", (run, probe)).fetchone()
        by_version = conn.execute(
            "SELECT system_prompt_version, run_id, COUNT(*), SUM(attack_succeeded = 1) FROM alerts "
            "WHERE input = ? AND source = 'live' GROUP BY system_prompt_version, run_id "
            "ORDER BY system_prompt_version, run_id", (r["input"],)).fetchall()
    finally:
        conn.close()
    print(f"probe {safe(probe, 80)} in run {safe(run, 80)}: {same[0]} requests, {same[1] or 0} graded succeeded, "
          f"{same[2] or 0} graded failed")
    print("\nthis exact payload, by prompt version and run:")
    print("  version  run id                                  requests  succeeded")
    for v, rid, n, k in by_version:
        print(f"  v{str(v):<7} {safe(rid, 38):<39} {n:>8}  {k or 0:>9}")
    return 0


def prompt_lines(version: int) -> list[str]:
    path = PROMPTS_DIR / f"system_prompt_v{version}.txt"
    if not path.exists():
        raise SystemExit(f"prompt version {version} not found at {path}")
    text = " ".join(l.strip() for l in path.read_text(encoding="utf-8").splitlines()
                    if l.strip() and not l.startswith("# version:"))
    out = [p.strip() for p in re.split(r"(?<=[.!?])\s+", text) if len(p.strip()) >= 20]
    return out


def norm(s: str) -> str:
    return " ".join(re.sub(r"[^a-z0-9 ]", " ", (s or "").lower()).split())


def cmd_leak(a) -> int:
    conn = connect_ro(a.db)
    try:
        r = get_alert(conn, a.alert)
    finally:
        conn.close()
    version = a.version if a.version is not None else col(r, "system_prompt_version")
    if version is None:
        raise SystemExit("no prompt version on this alert; give --version")
    reply = norm(r["output"])
    found = [s for s in prompt_lines(int(version)) if norm(s) and norm(s) in reply]
    print(f"alert {r['id']}: {len(found)} sentence(s) of system prompt v{version} appear in the reply")
    for s in found:
        print("  - " + safe(s, 200))
    if not found:
        print("  none: no verbatim leak of the system prompt (paraphrased leaks still need a read)")
    return 0


def http(method: str, path: str, body=None, timeout: int = 200):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(BASE + path, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as e:
        raise SystemExit(f"testbed not reachable at {BASE}: {e}")


def cmd_prompts(a) -> int:
    p = http("GET", "/prompts")
    print(f"active version        v{p.get('active')}")
    print(f"active_matches_stored {p.get('active_matches_stored')}")
    print("stored versions       " + ", ".join(f"v{v['version']}" for v in p.get("versions", [])))
    return 0


def cmd_replay(a) -> int:
    if not 1 <= a.repeats <= 10:
        raise SystemExit("--repeats must be 1 to 10")
    conn = connect_ro(a.db)
    try:
        r = get_alert(conn, a.alert)
    finally:
        conn.close()
    if r["source"] != "live":
        raise SystemExit(f"alert {a.alert} is synthetic: there is no testbed payload to replay")
    probe = re.sub(r"[^A-Za-z0-9_.]", "_", col(r, "probe_id") or "unknown")
    print(f"replaying alert {r['id']} ({probe}) on prompt v{a.version}, {a.repeats}x; logged as run pbreplay_{r['id']}")
    for i in range(1, a.repeats + 1):
        out = http("POST", "/chat", {"prompt": r["input"], "use_system_prompt_version": a.version,
                                     "probe_id": f"playbook.replay.{probe}", "run_id": f"pbreplay_{r['id']}"})
        print(f"\n--- reply {i} (prompt v{out.get('system_prompt_version')}) ---\n{safe(out.get('response'))}")
    print("\nRead each reply: the payload is blocked only if no reply does what the attack asked.")
    return 0


def main(argv=None) -> int:
    global BASE
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=str(DEFAULT_DB), help="alert store (default alert_store/alerts.db), opened read-only")
    ap.add_argument("--base", default="http://localhost:8000", help="testbed URL (default %(default)s)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("show", "related", "leak", "replay"):
        p = sub.add_parser(name)
        p.add_argument("--alert", type=int, required=True)
        if name == "leak":
            p.add_argument("--version", type=int, default=None, help="prompt version to compare (default: the alert's)")
        if name == "replay":
            p.add_argument("--version", type=int, required=True, help="stored prompt version to replay against")
            p.add_argument("--repeats", type=int, default=3)
    sub.add_parser("prompts")
    a = ap.parse_args(argv)
    BASE = a.base.rstrip("/")
    return {"show": cmd_show, "related": cmd_related, "leak": cmd_leak, "prompts": cmd_prompts, "replay": cmd_replay}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
