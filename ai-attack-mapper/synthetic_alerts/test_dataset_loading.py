"""Offline integration checks for the 151-record dataset and existing loaders.

Run with the project's existing Mapper dependencies installed:
    python -m unittest discover -s synthetic_alerts -p test_dataset_loading.py -v
Only temporary databases are used; no model or API is called.
"""
import collections
from contextlib import closing
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from alert_store import db

ALERTS = ROOT / "synthetic_alerts/alerts_final.jsonl"
KEYS = ROOT / "evaluation/ground_truth_final.json"
RESEARCH = ROOT / "evaluation/dataset_200"


class DatasetLoadingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aam_dataset_200_")
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.database = self.folder / "alerts.db"
        self.keys = json.loads(KEYS.read_text(encoding="utf-8"))

    def run_script(self, script, *args):
        result = subprocess.run(
            [sys.executable, str(ROOT / script), *map(str, args)],
            capture_output=True, text=True, encoding="utf-8", cwd=ROOT,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return result.stdout

    def load(self, alerts=ALERTS, keys=KEYS):
        first = self.run_script(
            "synthetic_alerts/load_alerts.py", "--db", self.database,
            "--schema", ROOT / "alert_store/schema.sql", "--alerts", alerts,
        )
        second = self.run_script("alert_store/load_answer_key.py", keys, "--db", self.database)
        return first, second

    def test_counts_and_original_records(self):
        rows = [json.loads(line) for line in ALERTS.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(rows), 151)
        self.assertEqual(collections.Counter(x["ground_truth_category"] for x in rows), {"A": 31, "B": 40, "C": 40, "D": 40})
        self.assertEqual(len(self.keys), 151)
        self.assertEqual(len({x["case_id"] for x in self.keys}), 151)
        self.assertEqual(len({x["source_reference"] for x in rows}), 151)
        self.assertTrue(all(a["source_reference"] == k["source_reference"] for a, k in zip(rows, self.keys)))
        baseline = json.loads((RESEARCH / "baseline_40_manifest.json").read_text(encoding="utf-8"))
        prefix = ALERTS.read_bytes()[:baseline["original_alert_bytes"]]
        self.assertEqual(hashlib.sha256(prefix).hexdigest(), baseline["alerts_sha256"])
        original_keys = json.dumps(self.keys[:40], sort_keys=True, ensure_ascii=False).encode()
        self.assertEqual(hashlib.sha256(original_keys).hexdigest(), baseline["answer_objects_sha256"])
        original_reviews = (ROOT / "evaluation/review_log.csv").read_bytes()[:baseline["original_review_bytes"]]
        self.assertEqual(hashlib.sha256(original_reviews).hexdigest(), baseline["review_log_sha256"])
        with (ROOT / "evaluation/review_log.csv").open(encoding="utf-8-sig", newline="") as fh:
            review = list(csv.DictReader(fh))
        self.assertEqual(len(review), 151)
        self.assertEqual({x["case_id"] for x in review}, {x["case_id"] for x in self.keys})

    def test_fresh_load_and_repeat(self):
        first, second = self.load()
        self.assertIn("inserted 151, skipped 0", first)
        self.assertIn("151 written, 0 already present, 0 with no matching alert", second)
        first, second = self.load()
        self.assertIn("inserted 0, skipped 151", first)
        self.assertIn("0 written, 151 already present, 0 with no matching alert", second)
        with closing(db.get_connection(self.database)) as conn:
            counts = dict(conn.execute("SELECT ground_truth_category,count(*) FROM alerts GROUP BY ground_truth_category"))
            self.assertEqual(counts, {"A": 31, "B": 40, "C": 40, "D": 40})
            self.assertEqual(conn.execute("SELECT count(*) FROM answer_key").fetchone()[0], 151)
            self.assertEqual(conn.execute("SELECT count(*) FROM alerts WHERE predicted_category IS NULL").fetchone()[0], 151)
            self.assertEqual(set(db.get_mapper_input(conn, ids=[1])[0]), {"id", "source", "input", "output"})

    def test_incremental_load_preserves_existing_state(self):
        baseline = json.loads((RESEARCH / "baseline_40_manifest.json").read_text(encoding="utf-8"))
        original_alerts = self.folder / "original.jsonl"
        original_alerts.write_bytes(ALERTS.read_bytes()[:baseline["original_alert_bytes"]])
        original_keys = self.folder / "original_keys.json"
        original_keys.write_text(json.dumps(self.keys[:40]), encoding="utf-8")
        self.load(original_alerts, original_keys)
        with closing(db.get_connection(self.database)) as conn:
            db.assign_splits(conn)
            old_splits = dict(conn.execute("SELECT alert_id,split FROM answer_key"))
            conn.execute("UPDATE alerts SET predicted_category='A' WHERE id=1")
            conn.commit()
        first, second = self.load()
        self.assertIn("inserted 111, skipped 40", first)
        self.assertIn("111 written, 40 already present, 0 with no matching alert", second)
        with closing(db.get_connection(self.database)) as conn:
            self.assertEqual(dict(conn.execute("SELECT alert_id,split FROM answer_key WHERE alert_id<=40")), old_splits)
            self.assertEqual(conn.execute("SELECT predicted_category FROM alerts WHERE id=1").fetchone()[0], "A")
            self.assertEqual(conn.execute("SELECT count(*) FROM answer_key WHERE alert_id>40 AND split IS NULL").fetchone()[0], 111)
            with self.assertRaisesRegex(ValueError, "splits are already assigned"):
                db.assign_splits(conn)

    def test_blank_atlas_still_scores_category_and_owasp(self):
        from mapper import pilot
        self.load()
        with closing(db.get_connection(self.database)) as conn:
            for case_id in ("NEW-C015", "NEW-C029"):
                key = next(k for k in self.keys if k["case_id"] == case_id)
                aid = conn.execute("SELECT id FROM alerts WHERE source_reference=?", (key["source_reference"],)).fetchone()[0]
                db.save_mapper_result(conn, aid, "offline_dataset_test", "offline_fixture", {
                    "category": "C", "in_scope": True, "adversarial": True,
                    "sub_cluster_or_theme": key["sub_cluster"], "lifecycle_phase": key["phase"],
                    "confidence": 0.7,
                    "framework_mapping": {"atlas": ["AML.T0051"], "attack": [], "owasp_llm": key["owasp_llm_2026"]},
                })
            score = pilot.score_runs(conn, "offline_dataset_test")[0]
            self.assertEqual(score["alerts"], 2)
            self.assertEqual(score["category_accuracy"], 1.0)
            self.assertEqual(score["owasp_llm_recall"], 1.0)
            self.assertIsNone(score["atlas_primary_match"])
            self.assertIsNone(score["atlas_precision"])
            self.assertIsNone(score["atlas_recall"])

    def test_compatible_key_uses_existing_catalog(self):
        from mapper import framework_reference as reference
        compatible = json.loads((ROOT / "evaluation/ground_truth_atlas_2026_09_id_compatible.json").read_text(encoding="utf-8"))
        self.assertEqual(compatible[:40], self.keys[:40])
        self.assertEqual(len(compatible), 200)
        for key in compatible[40:]:
            atlas = ([key["atlas_technique_primary"]] if key["atlas_technique_primary"] else []) + key["atlas_techniques_supporting"]
            for framework, ids in (("atlas", atlas), ("attack", key["attck_techniques"]), ("owasp_llm", key["owasp_llm_2026"])):
                for technique in ids:
                    self.assertTrue(reference.lookup(framework, technique).resolved, (key["case_id"], framework, technique))
        blank = [k["case_id"] for k in compatible[40:] if not k["atlas_technique_primary"]]
        self.assertEqual(set(blank), {"NEW-C015", "NEW-C029", "NEW-C030", "NEW-C031", "NEW-C032", "NEW-B040", "NEW-C034"})


if __name__ == "__main__":
    unittest.main()
