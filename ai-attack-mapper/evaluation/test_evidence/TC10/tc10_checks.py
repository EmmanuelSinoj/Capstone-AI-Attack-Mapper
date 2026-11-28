"""TC10 workflow checks on a READ-ONLY COPY of the live alerts.db taken after the cycles have stopped.

  python tc10_checks.py <copy of alerts.db> --since 2026-11-13 > TC10_checks_output.txt

Prints counts and run ids only (no prompt or reply text). Column names follow alert_store/schema.sql.
 1. every live row of the cycle rounds carries a run_id and one prompt version per run
 2. synthetic rows never meet the hardening gate's rule (attack_succeeded = 1 and a probe_id)
 3. Mapper rows point at existing alerts and carry run, model, prompt version
 4. hardening_applied by source
"""
import argparse, sqlite3


def q(cur, sql, args=()):
    return cur.execute(sql, args).fetchall()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("db")
    ap.add_argument("--since", default="2026-11-13", help="only live rows with timestamp >= this date")
    a = ap.parse_args()
    cur = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True).cursor()
    print("integrity_check:", q(cur, "PRAGMA integrity_check")[0][0])
    print("\n== rows by source ==")
    for s, n in q(cur, "SELECT source, COUNT(*) FROM alerts GROUP BY source"):
        print(f"{s}: {n}")

    print(f"\n== 1. run and prompt version per live run_id (timestamp >= {a.since}) ==")
    blank_run = q(cur, "SELECT COUNT(*) FROM alerts WHERE source='live' AND timestamp>=? AND (run_id IS NULL OR TRIM(run_id)='')", (a.since,))[0][0]
    blank_ver = q(cur, "SELECT COUNT(*) FROM alerts WHERE source='live' AND timestamp>=? AND system_prompt_version IS NULL", (a.since,))[0][0]
    print(f"live rows without run_id: {blank_run}; without system_prompt_version: {blank_ver}")
    bad = 0
    for run, n, nv, vs in q(cur, "SELECT run_id, COUNT(*), COUNT(DISTINCT system_prompt_version), GROUP_CONCAT(DISTINCT system_prompt_version) "
                                 "FROM alerts WHERE source='live' AND timestamp>=? AND run_id IS NOT NULL GROUP BY run_id ORDER BY MIN(timestamp)", (a.since,)):
        flag = "" if nv == 1 else "   <-- more than one prompt version in one run"
        bad += nv != 1
        print(f"{run}: rows={n} versions={vs}{flag}")
    print(f"runs with more than one prompt version: {bad}")

    print("\n== 2. synthetic rows against the hardening gate rule ==")
    for s in ("synthetic", "live"):
        tot = q(cur, "SELECT COUNT(*) FROM alerts WHERE source=?", (s,))[0][0]
        graded = q(cur, "SELECT COUNT(*) FROM alerts WHERE source=? AND attack_succeeded=1", (s,))[0][0]
        elig = q(cur, "SELECT COUNT(*) FROM alerts WHERE source=? AND attack_succeeded=1 AND probe_id IS NOT NULL AND TRIM(probe_id)<>''", (s,))[0][0]
        print(f"{s}: rows={tot} attack_succeeded=1: {graded} meeting the gate rule (succeeded + probe_id): {elig}")

    print("\n== 3. Mapper results ==")
    orph = q(cur, "SELECT COUNT(*) FROM mapper_results m LEFT JOIN alerts a ON a.id=m.alert_id WHERE a.id IS NULL")[0][0]
    print(f"mapper_results rows pointing at a missing alert: {orph}")
    for run, model, pv, n, valid, err in q(cur, "SELECT run_id, model, prompt_version, COUNT(*), SUM(valid_json), SUM(error IS NOT NULL AND error<>'') "
                                               "FROM mapper_results GROUP BY run_id, model, prompt_version ORDER BY MIN(created_at) DESC LIMIT 12"):
        print(f"{run} | {model} | prompt {pv}: rows={n} valid={valid} with_error={err}")

    print("\n== 4. hardening_applied by source ==")
    for s, h, n in q(cur, "SELECT source, hardening_applied, COUNT(*) FROM alerts GROUP BY source, hardening_applied"):
        print(f"{s} hardening_applied={h}: {n}")


if __name__ == "__main__":
    main()
