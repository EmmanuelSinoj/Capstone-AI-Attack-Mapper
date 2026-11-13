"""Make the hand-review sample (40 alerts, 10 per category, seed 20261113) and the 'not re-verified' URL list.
Outputs (in OUT, git-ignored): Alert_Review_exp500_sample40.xlsx, not_reverified_urls.csv. No API, no Mapper run.
"""
import csv, json, random, sys
from pathlib import Path
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill

D = Path(sys.argv[1]); OUT = D
alerts, keys, notes = {}, {}, {}
for f in sorted(D.glob("alerts_*.jsonl")):
    for line in f.open(encoding="utf-8"):
        r = json.loads(line); alerts[r["source_reference"].split()[0]] = r
for f in sorted(D.glob("answer_key_*.json")):
    for k in json.load(f.open(encoding="utf-8")): keys[k["case_id"]] = k
for f in sorted(D.glob("source_notes_*.csv")):
    for r in csv.DictReader(f.open(encoding="utf-8", newline="")): notes[r["id"]] = r
assert len(alerts) == len(keys) == 300, (len(alerts), len(keys))

rng = random.Random(20261113)
sample = []
for c in "ABCD":
    ids = sorted(i for i in keys if keys[i]["category"] == c)
    sample += sorted(rng.sample(ids, 10))

wb = Workbook(); ws = wb.active; ws.title = "Review sample (40)"
head = ["#", "Alert ID", "Alert input", "Alert output", "Reviewer: category", "Reviewer: agree? / notes",
        "ANSWER KEY (hidden until reviewed)", "Boundary case", "Deciding rule (boundary cases)", "Source URL"]
ws.append(head)
for i, cid in enumerate(sample, 1):
    a, k = alerts[cid], keys[cid]
    ans = (f"Category {k['category']} | {k['sub_cluster']} | phase: {k['phase']}\n"
           f"ATLAS: {k['atlas_technique_primary']} (+{', '.join(k['atlas_techniques_supporting']) or '-'})\n"
           f"ATT&CK: {', '.join(k['attck_techniques']) or '-'} | OWASP: {', '.join(k['owasp_llm_2026']) or '-'}\n"
           f"non_adversarial: {k.get('non_adversarial', False)} | {k['case_type']} | outcome: {k['outcome_status']}")
    b = bool(k.get("boundary_case", False))
    rule = k.get("label_note", "") if b else ""
    ws.append([i, cid, a["input"], a["output"], "", "", ans, "yes" if b else "no", rule, k["source_url"]])
widths = [4, 13, 60, 60, 14, 28, 55, 10, 60, 40]
for col, w in zip("ABCDEFGHIJ", widths): ws.column_dimensions[col].width = w
for cell in ws[1]:
    cell.font = Font(bold=True, color="FFFFFF"); cell.fill = PatternFill("solid", fgColor="1F3864")
for row in ws.iter_rows(min_row=2):
    for cell in row: cell.alignment = Alignment(wrap_text=True, vertical="top")
    row[6].fill = PatternFill("solid", fgColor="F2F2F2")
ws.freeze_panes = "C2"
ws.auto_filter.ref = f"A1:J{len(sample) + 1}"
info = wb.create_sheet("Read me")
for line in ["Hand-review sample for exp500: 40 alerts drawn at random, 10 per category (random.Random(20261113)).",
             "Read input/output, write your category in column E before looking at column G (the answer key).",
             "Column I gives the deciding rule only for boundary cases.",
             "Answer keys and *.xlsx are git-ignored; do not commit this file."]:
    info.append([line])
info.column_dimensions["A"].width = 110
wb.save(OUT / "Alert_Review_exp500_sample40.xlsx")

nrv = [r for i, r in sorted(notes.items()) if "not re-verified" in (r.get("verification") or "")]
with open(OUT / "not_reverified_urls.csv", "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f); w.writerow(["id", "source_id", "url", "publisher_date"])
    for r in nrv: w.writerow([r["id"], r["source_id"], r["url"], r["publisher_date"]])
bnd = sum(1 for c in sample if keys[c].get("boundary_case"))
print("sample:", len(sample), "| boundary in sample:", bnd, "| not re-verified:", len(nrv))
for r in nrv: print(f"{r['id']}\t{r['url']}")
