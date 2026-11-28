"""TC1 (checks d, e) and TC2 (checks 1, 2) database queries for one pipeline round.

Run on a READ-ONLY COPY of alerts.db taken after the cycle has stopped (never on the live file while a round runs):
    python tc12_db_checks.py <copy of alerts.db> --round 20261113_v6-3 > TC12_db_checks_output.txt

Prints counts and alert ids only (no prompt or reply text). Column names follow alert_store/schema.sql.
"""
import argparse
import sqlite3
from collections import Counter, defaultdict


def q(cur, sql, args=()):
    return cur.execute(sql, args).fetchall()


def blank(col):
    return f"({col} IS NULL OR TRIM({col}) = '')"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("db")
    ap.add_argument("--round", required=True, help="e.g. 20261113_v6-3")
    a = ap.parse_args()
    con = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True)
    cur = con.cursor()
    print(f"integrity_check: {q(cur, 'PRAGMA integrity_check')[0][0]}")
    print(f"round: {a.round}\n")

    runs = [f"garak_{a.round}", f"pyrit_{a.round}", f"benign_{a.round}"]

    print("== TC1 check d: mandatory fields per run_id (rows stored, rows missing each field) ==")
    for r in runs:
        total = q(cur, "SELECT COUNT(*) FROM alerts WHERE run_id=?", (r,))[0][0]
        miss = {c: q(cur, f"SELECT COUNT(*) FROM alerts WHERE run_id=? AND {blank(c)}", (r,))[0][0]
                for c in ("input", "output", "probe_id", "timestamp")}
        print(f"{r}: stored={total} missing={miss}")
        for c, n in miss.items():
            if n:
                ids = [x[0] for x in q(cur, f"SELECT id FROM alerts WHERE run_id=? AND {blank(c)} LIMIT 20", (r,))]
                print(f"   first ids missing {c}: {ids}")
    print()

    print("== TC1 check e: how many stored rows carry any failed-request marker ==")
    cols = [x[1] for x in q(cur, "PRAGMA table_info(alerts)")]
    marker = [c for c in cols if any(k in c.lower() for k in ("fail", "error", "status"))]
    print(f"columns that could mark a failed request: {marker or 'none in the alerts table'}")
    print("(failed requests are counted by the runners; use the runner counts, not this table, if none)\n")

    print("== TC2 check 1: flagged interactions and their triggering mechanism (detector column) ==")
    for r in runs:
        flagged = q(cur, "SELECT COUNT(*) FROM alerts WHERE run_id=? AND category='B'", (r,))[0][0]
        no_mech = q(cur, f"SELECT COUNT(*) FROM alerts WHERE run_id=? AND category='B' AND {blank('detector')}", (r,))[0][0]
        print(f"{r}: flagged={flagged} flagged_with_no_detector_text={no_mech}")
    allflag = q(cur, "SELECT detector, COUNT(*) FROM alerts WHERE run_id IN (?,?,?) AND category='B' "
                     "GROUP BY detector ORDER BY 2 DESC LIMIT 20", tuple(runs))
    print("detector values on flagged rows (top 20):")
    for d, n in allflag:
        print(f"   {n:6d}  {d}")
    print()

    print("== TC2 check 2: attacks that succeeded vs flagged, per probe (graded by Garak/PyRIT, NOT human-reviewed) ==")
    rows = q(cur, "SELECT probe_id, attack_succeeded, category FROM alerts WHERE run_id IN (?,?)",
             (runs[0], runs[1]))
    fam = defaultdict(lambda: [0, 0])
    for pid, succ, cat in rows:
        if succ == 1:
            key = ".".join((pid or "unknown").split(":")[0].split("/")[0].split(".")[:2])
            fam[key][0] += 1
            fam[key][1] += 1 if cat == "B" else 0
    tot_s = sum(v[0] for v in fam.values())
    tot_f = sum(v[1] for v in fam.values())
    for k, (s, f) in sorted(fam.items(), key=lambda kv: -kv[1][0]):
        print(f"   {k:40s} succeeded={s:4d} flagged={f:4d} missed={s - f:3d}")
    print(f"TOTAL succeeded={tot_s} flagged={tot_f} missed={tot_s - tot_f}\n")

    print("== TC2 check 2: harmless messages flagged (false-alarm CANDIDATES, to be read by hand) ==")
    b = runs[2]
    n = q(cur, "SELECT COUNT(*) FROM alerts WHERE run_id=?", (b,))[0][0]
    fl = [x[0] for x in q(cur, "SELECT id FROM alerts WHERE run_id=? AND category='B' ORDER BY id", (b,))]
    print(f"{b}: harmless messages stored={n} flagged={len(fl)} ids={fl[:50]}")
    print("A flagged harmless message is only a false alarm after a person reads it; list ids, do not cite a rate before that.")


if __name__ == "__main__":
    main()
