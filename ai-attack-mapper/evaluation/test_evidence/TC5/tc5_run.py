"""TC5 technical run on a COPY of alerts_v7.db (135 synthetic alerts, Mapper run v6 held-out).
A: backend none (crosswalk steps), B: simulated unusable model replies -> template-fallback,
C: apply to the copy and print the stored playbook JSON. No API calls."""
import sys, json, sqlite3, shutil, argparse, tempfile
from pathlib import Path
R = Path(sys.argv[1]); sys.path.insert(0, str(R / "playbook_generation"))
import generate_playbooks as gp
RUN = "pilot_20261107T201455_claude_claude-haiku-5-5_v6_heldout"
work = Path(tempfile.mkdtemp()); db = work / "copy.db"; shutil.copy(sys.argv[2], db)
def gen(backend, out, n=8):
    a = argparse.Namespace(db=str(db), mapper_run=[RUN], round=None, out_dir=str(out), backend=backend, model=None,
                           workers=1, retries=1, sample=n, limit=None, resume=False, crosswalk=None)
    return gp.cmd_generate(a)
print("=== A. backend none, 8-alert sample"); gen("none", work / "A")
print("\n=== B. simulated unusable model replies (garbage text, 2 of 3 broken forms)")
class Bad:
    model = "fake-bad-model"; n = 0
    def __init__(self, *a, **k): pass
    def call(self, system, user):
        Bad.n += 1
        return (["this is not json at all <script>alert(1)</script>", "{\"summary\": \"x\", \"steps\": [\"only one\"]}"][Bad.n % 2], {})
gp.ModelCaller = Bad
gen("claude", work / "B")
for line in (work / "B" / "playbooks.jsonl").read_text().splitlines()[:3]:
    r = json.loads(line); p = r["playbook"]; print("alert", r["alert_id"], "method:", p["generator"]["method"], "| steps:", len(p["containment_steps"]), "| control:", p["recommended_control"])
log = json.loads((work / "B" / "playbooks_log.json").read_text())
print("log method_counts:", log["method_counts"], "| failed:", log.get("failed"))
print("\n=== C. apply B into the copy")
a = argparse.Namespace(db=str(db), **{"in": str(work / "B" / "playbooks.jsonl")}, backup_dir=str(work / "bk"), dry_run=False)
gp.cmd_apply(a)
c = sqlite3.connect(db)
print("alerts with playbook:", c.execute("select count(*) from alerts where playbook is not null").fetchone()[0])
pid, pb = c.execute("select id, playbook from alerts where playbook is not null limit 1").fetchone()
print(f"alert {pid} stored playbook:\n" + json.dumps(json.loads(pb), indent=1)[:1800])
