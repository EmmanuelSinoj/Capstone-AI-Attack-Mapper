"""Tests for accuracy_eval.py on a small hand-built database. Standard library only.

    python3 evaluation/test_accuracy_eval.py
"""

import csv
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import accuracy_eval as ae  # noqa: E402

SCHEMA = HERE.parent / "alert_store" / "schema.sql"

# alert_id: (split, truth category, truth sub, atlas primary, attck, owasp)
KEY = {
    1: ("dev", "A", "AI-assisted phishing", "AML.T0052", '["T1566"]', "[]"),
    2: ("dev", "B", "Poisoning & backdoor", "AML.T0020", "[]", '["LLM05"]'),
    3: ("dev", "C", "LLM service abuse & cost", "AML.T0034", "[]", '["LLM06"]'),
    4: ("dev", "D", "Agent tool & API misuse", "AML.T0053", "[]", '["LLM03"]'),
    5: ("heldout", "A", "AI-assisted malware", "AML.T0102", '["T1059"]', "[]"),
    6: ("heldout", "B", "AI supply chain", "AML.T0010", "[]", '["LLM04"]'),
}
# run "r": alert_id: (valid, predicted category, predicted sub, atlas, attck, owasp)
PRED = {
    1: (1, "A", "AI-assisted phishing", '["AML.T0052", "AML.T0051"]', '["T1566"]', "[]"),
    2: (1, "B", "poisoning & BACKDOOR", '["AML.T0020"]', "[]", '["LLM05"]'),   # sub-cluster: normalized match only
    3: (1, "D", "Agent tool & API misuse", '["AML.T0053"]', "[]", '["LLM03"]'),  # C -> D
    4: (0, None, None, None, None, None),                                    # unusable reply
    5: (1, "A", "AI-assisted malware", '["AML.T0102"]', '["T1059"]', "[]"),
    6: (1, "A", "AI-assisted malware", "[]", "[]", "[]"),                    # B -> A
}


def make_db(path):
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA.read_text(encoding="utf-8"))
    cols = {r[1] for r in conn.execute("PRAGMA table_info(alerts)")}
    for aid in list(KEY) + [7]:
        row = {"id": aid, "source": "synthetic" if aid in KEY else "live", "input": f"in {aid}", "output": "out"}
        if aid in KEY:
            row["source_reference"] = f"case-{aid}"
        else:
            row["system_prompt_version"] = "v1"
        row = {k: v for k, v in row.items() if k in cols}
        conn.execute(f"INSERT INTO alerts ({','.join(row)}) VALUES ({','.join('?' * len(row))})", list(row.values()))
    for aid, (split, cat, sub, prim, attck, owasp) in KEY.items():
        conn.execute("INSERT INTO answer_key (alert_id, category, sub_cluster, atlas_primary, atlas_supporting,"
                     " attck_techniques, owasp_categories, in_scope, adversarial, split) VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (aid, cat, sub, prim, "[]", attck, owasp, 1, 1, split))
    for aid, (valid, cat, sub, atlas, attck, owasp) in list(PRED.items()) + [(7, (1, "B", "x", "[]", "[]", "[]"))]:
        conn.execute("INSERT INTO mapper_results (alert_id, run_id, model, prompt_version, repeat_no, valid_json,"
                     " predicted_category, sub_cluster, in_scope, adversarial, atlas_technique, attck_technique,"
                     " owasp_category, confidence) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (aid, "r", "m", "v6", 1, valid, cat, sub, 1 if valid else None, 1 if valid else None,
                      atlas, attck, owasp, 0.9 if valid else None))
    conn.commit()
    conn.close()


class TestAccuracy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = str(Path(cls.tmp.name) / "t.db")
        make_db(cls.db)
        cls.out = Path(cls.tmp.name) / "res" / "acc"
        ae.main(["--db", cls.db, "--run-id", "r", "--out", str(cls.out)])
        cls.res = json.loads(cls.out.with_name("acc.json").read_text())

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_splits_reported_separately_plus_all(self):
        self.assertEqual(set(self.res["results"]), {"dev", "heldout", "all"})
        self.assertEqual(self.res["results"]["dev"]["alerts"], 4)
        self.assertEqual(self.res["results"]["heldout"]["alerts"], 2)

    def test_live_alert_not_scored_but_counted(self):
        self.assertEqual(self.res["meta"]["unscored_replies"], {"r": 1})

    def test_dev_category_numbers(self):
        cat = self.res["results"]["dev"]["category"]
        self.assertEqual(cat["accuracy"], round(2 / 3, 3))         # 2 of 3 valid replies right
        self.assertEqual(cat["accuracy_strict"], 0.5)              # 2 of 4
        cm = cat["confusion_matrix"]
        self.assertEqual(cm["C"]["D"], 1)
        self.assertEqual(cm["D"]["no answer"], 1)
        d = cat["per_category"]["D"]
        self.assertEqual((d["tp"], d["fp"], d["fn"]), (0, 1, 1))
        self.assertEqual(d["precision"], 0.0)
        c = cat["per_category"]["C"]
        self.assertIsNone(c["precision"])                           # never predicted
        self.assertEqual(c["recall"], 0.0)

    def test_heldout_numbers(self):
        cat = self.res["results"]["heldout"]["category"]
        a, b = cat["per_category"]["A"], cat["per_category"]["B"]
        self.assertEqual((a["precision"], a["recall"]), (0.5, 1.0))
        self.assertEqual((b["precision"], b["recall"], b["support"]), (None, 0.0, 1))
        self.assertEqual(cat["per_category"]["C"]["support"], 0)

    def test_sub_cluster_exact_vs_normalized(self):
        sc = self.res["results"]["dev"]["sub_cluster"]
        self.assertEqual(sc["accuracy_exact"], round(1 / 3, 3))
        self.assertEqual(sc["accuracy_normalized"], round(2 / 3, 3))

    def test_framework_micro(self):
        atlas = self.res["results"]["dev"]["framework_ids"]["atlas"]
        # valid dev replies: alert 1 predicts 2 (1 right), 2 predicts 1 (right), 3 predicts 1 (wrong)
        self.assertEqual((atlas["ids_predicted"], atlas["ids_correct"], atlas["ids_in_key"]), (4, 2, 3))
        self.assertEqual(atlas["precision"], 0.5)
        self.assertEqual(atlas["recall"], round(2 / 3, 3))

    def test_framework_without_key_ids_is_skipped(self):
        # dev ATT&CK: only alert 1 has key IDs; alert 2 and 3 predicted none / none, alert 4 invalid
        attck = self.res["results"]["dev"]["framework_ids"]["attack"]
        self.assertEqual(attck["alerts_with_key_ids"], 1)
        self.assertEqual(attck["alerts_skipped_no_key_ids"], 2)
        # dev OWASP: alert 1 has no key IDs, so nothing it predicts can lower precision
        owasp = self.res["results"]["dev"]["framework_ids"]["owasp_llm"]
        self.assertEqual(owasp["alerts_skipped_no_key_ids"], 1)
        self.assertEqual(owasp["precision"], 0.5)          # alert 2 right, alert 3 wrong

    def test_null_atlas_primary_and_unsplit_alerts(self):
        tmp = Path(self.tmp.name)
        db = str(tmp / "expanded.db")
        make_db(db)
        conn = sqlite3.connect(db)
        # a newly added alert: no split yet, key deliberately asserts no ATLAS IDs
        conn.execute("INSERT INTO alerts (id, source, input, output, source_reference) VALUES (8,'synthetic','x','y','case-8')")
        conn.execute("INSERT INTO answer_key (alert_id, category, sub_cluster, atlas_primary, atlas_supporting,"
                     " attck_techniques, owasp_categories, in_scope, adversarial, split)"
                     " VALUES (8,'C','RAG poisoning & data extraction',NULL,'[]','[]','[\"LLM09\"]',1,1,NULL)")
        conn.execute("INSERT INTO mapper_results (alert_id, run_id, model, prompt_version, repeat_no, valid_json,"
                     " predicted_category, sub_cluster, in_scope, adversarial, atlas_technique, attck_technique,"
                     " owasp_category, confidence) VALUES (8,'r','m','v6',1,1,'C','RAG poisoning & data extraction',"
                     "1,1,'[\"AML.T0070\"]','[]','[\"LLM09\"]',0.8)")
        conn.commit()
        conn.close()
        out = tmp / "expanded"
        ae.main(["--db", db, "--run-id", "r", "--out", str(out)])
        res = json.loads(out.with_name("expanded.json").read_text())["results"]
        self.assertEqual(set(res), {"dev", "heldout", "unsplit", ae.HEADLINE, "all"})
        self.assertEqual(res[ae.HEADLINE]["alerts"], 3)          # held-out 5, 6 + new 8; dev excluded
        self.assertEqual(res["unsplit"]["category"]["accuracy"], 1.0)
        self.assertEqual(res["unsplit"]["framework_ids"]["atlas"]["alerts_skipped_no_key_ids"], 1)
        self.assertEqual(res["all"]["alerts"], 7)

    def test_headline_only_when_needed_and_selectable(self):
        # only dev + held-out: the headline is the held-out split, so no extra group
        self.assertNotIn(ae.HEADLINE, self.res["results"])
        out = Path(self.tmp.name) / "hl"
        ae.main(["--db", self.db, "--run-id", "r", "--split", "headline", "--out", str(out)])
        res = json.loads(out.with_name("hl.json").read_text())["results"]
        self.assertEqual(list(res), [ae.HEADLINE])
        self.assertEqual(res[ae.HEADLINE]["alerts"], 2)

    def test_unknown_split_value_is_reported_not_dropped(self):
        rows = [{"split": "other", "alert_id": 1}, {"split": "dev", "alert_id": 2}]
        groups = ae.evaluate.__code__.co_consts  # evaluate itself is exercised below through score()
        by = {}
        real_score = ae.score
        ae.score = lambda rs: {"alerts": len(rs)}
        try:
            by = ae.evaluate(rows, "all")
        finally:
            ae.score = real_score
        self.assertEqual(by["other"]["alerts"], 1)
        self.assertEqual(by[ae.HEADLINE]["alerts"], 1)
        self.assertEqual(by["all"]["alerts"], 2)

    def test_wilson(self):
        self.assertEqual(ae.wilson(0, 0), None)
        lo, hi = ae.wilson(22, 24)
        self.assertTrue(0.7 < lo < 0.8 and 0.95 < hi < 1.0)

    def test_csv_files(self):
        rows = list(csv.reader(self.out.with_name("acc_confusion.csv").open()))
        self.assertEqual(rows[0][2:8], ae.PRED_LABELS)
        self.assertEqual(len(rows), 1 + 3 * 4)                      # header + 3 splits x 4 truth rows
        pc = list(csv.reader(self.out.with_name("acc_per_category.csv").open()))
        self.assertIn("macro_avg", [r[1] for r in pc])

    def test_split_filter(self):
        out = Path(self.tmp.name) / "only_heldout"
        ae.main(["--db", self.db, "--run-id", "r", "--split", "heldout", "--out", str(out)])
        res = json.loads(out.with_name("only_heldout.json").read_text())
        self.assertEqual(set(res["results"]), {"heldout"})

    def test_unknown_run(self):
        with self.assertRaises(SystemExit):
            ae.main(["--db", self.db, "--run-id", "nope", "--out", str(Path(self.tmp.name) / "x")])

    def test_db_not_written(self):
        before = Path(self.db).stat().st_mtime
        ae.main(["--db", self.db, "--run-id", "r", "--out", str(Path(self.tmp.name) / "y")])
        self.assertEqual(before, Path(self.db).stat().st_mtime)


KEY_FILE = HERE / "ground_truth_final.json"


@unittest.skipUnless(KEY_FILE.exists() and len(json.loads(KEY_FILE.read_text(encoding="utf-8"))) > 40,
                     "needs the expanded answer key (PR #20)")
class TestExpandedKey(unittest.TestCase):
    """The real expanded key: the original 40 split first (assign_split.py: 16 dev / 24 held-out), the new
    alerts loaded afterwards with split NULL, as the loader leaves them. A Mapper run that copies the key is
    scored; the headline must be every non-dev alert and NEW-C015 (no ATLAS answer) must be skipped for ATLAS."""

    def test_expanded_key(self):
        sys.path.insert(0, str(HERE.parent))
        from alert_store import db as store
        keys = json.loads(KEY_FILE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "x.db")
            conn = sqlite3.connect(path)
            conn.executescript(SCHEMA.read_text(encoding="utf-8"))
            conn.row_factory = sqlite3.Row

            def load(batch):
                for k in batch:
                    conn.execute("INSERT INTO alerts (source, input, output, source_reference, ground_truth_category) "
                                 "VALUES ('synthetic', 'i', 'o', ?, ?)", (k["source_reference"], k["category"]))
                    aid = conn.execute("SELECT id FROM alerts WHERE source_reference = ?", (k["source_reference"],)).fetchone()[0]
                    conn.execute("INSERT INTO answer_key (alert_id, category, sub_cluster, atlas_primary, atlas_supporting,"
                                 " attck_techniques, owasp_categories, in_scope, adversarial) VALUES (?,?,?,?,?,?,?,?,?)",
                                 (aid, k["category"], k["sub_cluster"], k["atlas_technique_primary"],
                                  json.dumps(k["atlas_techniques_supporting"]), json.dumps(k["attck_techniques"]),
                                  json.dumps(k["owasp_llm_2026"]), 1 if k["in_scope"] else 0, 0 if k["non_adversarial"] else 1))
                conn.commit()
            load(keys[:40])
            store.assign_splits(conn)
            load(keys[40:])
            for r in conn.execute("SELECT k.*, a.id AS aid FROM answer_key k JOIN alerts a ON a.id = k.alert_id").fetchall():
                atlas = ([r["atlas_primary"]] if r["atlas_primary"] else []) + json.loads(r["atlas_supporting"])
                conn.execute("INSERT INTO mapper_results (alert_id, run_id, model, repeat_no, valid_json, predicted_category,"
                             " sub_cluster, in_scope, adversarial, atlas_technique, attck_technique, owasp_category, confidence)"
                             " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             (r["aid"], "copy", "m", 1, 1, r["category"], r["sub_cluster"], r["in_scope"], r["adversarial"],
                              json.dumps(atlas or ["AML.T0051"]), r["attck_techniques"], r["owasp_categories"], 0.9))
            conn.commit()
            conn.close()
            out = Path(tmp) / "res"
            ae.main(["--db", path, "--run-id", "copy", "--out", str(out)])
            res = json.loads(out.with_name("res.json").read_text())["results"]
        n_new = len(keys) - 40
        self.assertEqual(res["dev"]["alerts"], 16)
        self.assertEqual(res["heldout"]["alerts"], 24)
        self.assertEqual(res["unsplit"]["alerts"], n_new)
        self.assertEqual(res[ae.HEADLINE]["alerts"], 24 + n_new)
        self.assertEqual(res["all"]["alerts"], len(keys))
        for group in res.values():
            self.assertEqual(group["category"]["accuracy"], 1.0)
            for f in ("atlas", "attack", "owasp_llm"):
                v = group["framework_ids"][f]
                if v["alerts_with_key_ids"]:
                    self.assertEqual((v["precision"], v["recall"]), (1.0, 1.0), f)
        blank = [k for k in keys if not k["atlas_technique_primary"] and not k["atlas_techniques_supporting"]]
        self.assertEqual(res["all"]["framework_ids"]["atlas"]["alerts_skipped_no_key_ids"], len(blank))


if __name__ == "__main__":
    unittest.main(verbosity=1)
