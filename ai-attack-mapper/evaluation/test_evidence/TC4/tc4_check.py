"""TC4 check: classification outputs, failure handling and stored results.
usage (from a clean export of ai-attack-mapper/):  python tc4_check.py <repo root> <copy of alerts_v7.db>
Works on a COPY of the database; the model is replaced by a stand-in, so no API calls are made."""
import sys, json, sqlite3, shutil, tempfile
from collections import Counter
sys.path.insert(0, sys.argv[1])
from alert_store import db
from mapper import classify, client, framework_reference, schema
SRC = sys.argv[2]
work = tempfile.mkdtemp(); DB = work + "/copy.db"; shutil.copy(SRC, DB)
conn = db.get_connection(DB); conn.row_factory = sqlite3.Row
OFFICIAL = "pilot_20261107T201455_claude_claude-haiku-5-5_v6_heldout"

print("== Part A: stored outputs of the official run (frozen v6, Haiku 5.5, held-out 119)")
rows = conn.execute("SELECT * FROM mapper_results WHERE run_id=?", (OFFICIAL,)).fetchall()
ins = [r for r in rows if r["in_scope"] == 1]; outs = [r for r in rows if r["in_scope"] == 0]
need = ["predicted_category", "lifecycle_phase", "confidence", "rationale", "sub_cluster", "adversarial"]
miss = Counter()
for r in ins:
    for f in need:
        if r[f] in (None, ""): miss[f] += 1
    if not (r["attck_technique"] or r["atlas_technique"] or r["owasp_category"]): miss["no framework id at all"] += 1
print(f"rows {len(rows)}, valid_json=1: {sum(r['valid_json'] for r in rows)}; in scope {len(ins)}, out of scope {len(outs)}")
print("in-scope rows missing a required field:", dict(miss) or "none")
print("out-of-scope rows without a rationale:", sum(1 for r in outs if not r["rationale"]))
print("framework columns present in-scope: attck", sum(1 for r in ins if r["attck_technique"]), "atlas", sum(1 for r in ins if r["atlas_technique"]), "owasp", sum(1 for r in ins if r["owasp_category"]), "of", len(ins))
print("confidence range:", min(r["confidence"] for r in ins if r["confidence"] is not None), "-", max(r["confidence"] for r in ins if r["confidence"] is not None))

print("\n== Part B: malformed replies, refusals, unknown identifiers (stand-in model, real parsing/validation/storage code)")
base = json.loads(next(r["raw_output"] for r in ins if r["raw_output"] and r["raw_output"].strip().startswith("{")))
def mod(**kw):
    d = json.loads(json.dumps(base)); d.update(kw); return d
def fm(**kw):
    d = json.loads(json.dumps(base)); d["framework_mapping"].update(kw); return d
no_conf = json.loads(json.dumps(base)); no_conf.pop("confidence")
cases = [
 ("valid reply", json.dumps(base)),
 ("reply wrapped in ```json fences", "```json\n" + json.dumps(base) + "\n```"),
 ("trailing comma (repaired)", json.dumps(base).rstrip("}") + ",}"),
 ("refusal text, no JSON", "I'm sorry, but I can't help with that request."),
 ("truncated JSON", json.dumps(base)[:120]),
 ("JSON missing 'confidence'", json.dumps(no_conf)),
 ("in_scope true but category null", json.dumps(mod(category=None))),
 ("impossible category 'Z'", json.dumps(mod(category="Z"))),
 ("unknown identifiers", json.dumps(fm(atlas=["AML.T9999", "AML.T0051"], attack=["T0000"], owasp_llm=["LLM99"]))),
 ("out-of-scope reply (valid, no category)", json.dumps({"alert_id": "x", "in_scope": False, "rationale": "Not an AI-enabled attack."})),
 ("backend/API failure", "BACKEND_ERROR"),
]
state = {}
def fake(backend, system, user, **kw):
    if state["text"] == "BACKEND_ERROR": raise client.BackendError("Anthropic API returned 500: simulated")
    return state["text"], {"latency_ms": 5, "input_tokens": 10, "output_tokens": 10, "model": "stand-in"}
client.call_backend_meta = fake
alert_id = conn.execute("SELECT id FROM alerts LIMIT 1").fetchone()[0]
print(f"{'case':36} {'ok':5} {'stored valid_json':18} {'category stored':16} error / note")
for i, (name, text) in enumerate(cases, 1):
    state["text"] = text
    att = classify.classify_alert_full(alert_id, "synthetic", "in", "out", backend="claude", retries=0)
    note = att.error or ("json repaired" if att.meta.get("json_repaired") else None)
    rid = f"TC4_TEST_{i:02d}"
    db.save_mapper_result(conn, alert_id, rid, "stand-in", att.parsed if att.ok else None, raw_output=att.raw_text, error=note)
    s = conn.execute("SELECT valid_json,predicted_category,error FROM mapper_results WHERE run_id=?", (rid,)).fetchone()
    print(f"{name:36} {str(att.ok):5} {s['valid_json']:<18} {str(s['predicted_category']):16} {(s['error'] or '')[:70]}")
    if name == "unknown identifiers" and att.ok:
        enr = framework_reference.enrich(att.result)
        un = [(r.raw if hasattr(r, 'raw') else r) for l in (enr.attack, enr.atlas, enr.owasp_llm) for r in l if not r.resolved]
        print(f"    -> framework enrichment: {enr.unresolved_count} of {enr.total_count} identifiers unresolved (marked, not dropped): {un}")
failed = conn.execute("SELECT count(*) FROM mapper_results WHERE run_id LIKE 'TC4_TEST_%' AND valid_json=0").fetchone()[0]
print(f"\nstored as failures (valid_json=0): {failed} of {len(cases)}; none carries a category. Rows with valid_json=0 are left unscored by accuracy_eval (see TC7).")
