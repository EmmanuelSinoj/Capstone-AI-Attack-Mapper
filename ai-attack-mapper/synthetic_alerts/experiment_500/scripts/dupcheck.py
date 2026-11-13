"""Duplicate / near-duplicate and validity checks for exp500 alerts. No API calls.

python dupcheck.py <exp_dir> <base_alerts.jsonl> <base_key.json> <framework_ref.json>
"""
import collections, json, re, sys
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

exp, base_a, base_k, ref_p = map(Path, sys.argv[1:5])
load_jsonl = lambda p: [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
new = load_jsonl(exp / "alerts_exp500.jsonl")
key = json.loads((exp / "answer_key_exp500.json").read_text(encoding="utf-8"))
base = load_jsonl(base_a)
bkey = json.loads(base_k.read_text(encoding="utf-8"))
ref = json.loads(ref_p.read_text(encoding="utf-8"))

def norm(r):
    return re.sub(r"[^a-z0-9 ]+", " ", (r["input"] + " " + (r["output"] or "")).lower()).split()

new_ids = [r["source_reference"].split()[0] for r in new]
base_ids = [k["case_id"] for k in bkey]  # same order as alerts_final.jsonl
issues = []

# exact duplicates on normalized text
seen = {}
for i, r in enumerate(base + new):
    t = " ".join(norm(r))
    lab = (base_ids + new_ids)[i]
    if t in seen:
        issues.append(f"EXACT DUPLICATE: {lab} == {seen[t]}")
    seen.setdefault(t, lab)

# TF-IDF cosine (word 1-2 grams) and word 5-gram Jaccard
docs = [" ".join(norm(r)) for r in base + new]
tf = TfidfVectorizer(ngram_range=(1, 2), stop_words="english", sublinear_tf=True).fit(docs)
X = tf.transform(docs)
nb = len(base)
S = cosine_similarity(X[nb:], X)

def shingles(r, n=5):
    w = norm(r)
    return {tuple(w[i:i + n]) for i in range(len(w) - n + 1)}
SH = [shingles(r) for r in base + new]
jac = lambda a, b: len(SH[a] & SH[b]) / max(1, len(SH[a] | SH[b]))

COS_FLAG, JAC_FLAG = 0.30, 0.10
pairs, top = [], []
labels = base_ids + new_ids
for i in range(len(new)):
    row = []
    for j in range(len(base) + len(new)):
        if j == nb + i or (j >= nb and j < nb + i):
            continue  # self, or within-new pair already counted
        c, jc = float(S[i, j]), jac(nb + i, j)
        row.append((c, jc, labels[j]))
        if c >= COS_FLAG or jc >= JAC_FLAG:
            pairs.append({"new": new_ids[i], "other": labels[j], "scope": "vs135" if j < nb else "within-new",
                          "tfidf_cosine": round(c, 3), "jaccard_5gram": round(jc, 3)})
    c, jc, lab = max(row)
    top.append({"new": new_ids[i], "closest": lab, "tfidf_cosine": round(c, 3), "jaccard_5gram": round(jc, 3)})

# schema: same keys and order as the baseline alerts
bkeys = list(base[0].keys())
for r, i in zip(new, new_ids):
    if list(r.keys()) != bkeys:
        issues.append(f"SCHEMA keys differ: {i}")
    if r.get("ground_truth_category") is not None:
        issues.append(f"LABEL present in alerts file: {i}")
    if r["source"] != "synthetic" or not r["input"].strip() or not r["output"].strip():
        issues.append(f"SCHEMA empty/invalid field: {i}")

# answer key alignment, sources, framework IDs, vocabularies
SUB = {"A": {"AI-assisted phishing", "AI-assisted fraud & deepfakes", "AI-assisted malware", "AI-assisted command & control"},
       "B": {"Prompt injection & jailbreaking", "Poisoning & backdoor", "AI supply chain", "Extraction, inversion & adversarial"},
       "C": {"RAG poisoning & data extraction", "Conversation & hidden-context compromise", "Prompt & memory manipulation",
             "Prompt injection against LLM security tools", "Plugin RCE & insecure output handling", "LLM service abuse & cost"},
       "D": {"Agent tool & API misuse", "Autonomous offensive operations"}}
PHASES = {"Reconnaissance", "Weaponization", "Delivery", "Exploitation & Installation", "Command & Control", "Actions on Objectives"}
refs = {r["source_reference"] for r in new}
if len(refs) != len(new):
    issues.append("source_reference not unique")
if {k["source_reference"] for k in key} != refs or len(key) != len(new):
    issues.append("answer key does not align 1:1 with alerts")
base_urls = collections.defaultdict(list)
for k in bkey: base_urls[k["source_url"].rstrip("/")].append(k["case_id"])
src_count = collections.Counter([k["source_url"].rstrip("/") for k in key] + [k["source_url"].rstrip("/") for k in bkey])
warnings = []
for k in key:
    i = k["case_id"]
    if not k["source_url"].startswith("http"):
        issues.append(f"NO SOURCE URL: {i}")
    if k["source_url"].rstrip("/") in base_urls:
        warnings.append(f"source shared with the 135 (check it is a different operation): {i} ~ {base_urls[k['source_url'].rstrip('/')]}")
    if k["sub_cluster"] not in SUB.get(k["category"], ()):
        issues.append(f"sub_cluster not allowed for category: {i}")
    if k["phase"] not in PHASES:
        issues.append(f"phase not allowed: {i}")
    for a in [k["atlas_technique_primary"]] + k["atlas_techniques_supporting"]:
        if a not in ref["atlas"]:
            issues.append(f"ATLAS ID unknown: {i} {a}")
    for t in k["attck_techniques"]:
        if t not in ref["attack"]:
            issues.append(f"ATT&CK ID unknown: {i} {t}")
    for o in k["owasp_llm_2026"]:
        if o not in ref["owasp_llm"]:
            issues.append(f"OWASP ID unknown: {i} {o}")
new_urls = {k["source_url"].rstrip("/") for k in key}
for u, n in src_count.items():
    if u in new_urls and n > 3:
        issues.append(f"more than 3 alerts from one source (135 + new): {u} ({n})")

# answer-hinting words in alert text (trim rule from the 151 set)
hints = re.compile(r"\b(poison\w*|jailbr\w*|backdoor\w*|mitre|atlas|owasp)\b", re.I)
hint_hits = {i: sorted(set(m.lower() for m in hints.findall(r["input"] + " " + r["output"])))
             for r, i in zip(new, new_ids) if hints.search(r["input"] + " " + r["output"])}

report = {"counts": dict(collections.Counter(k["category"] for k in key)), "issues": issues, "warnings": warnings,
          "thresholds": {"tfidf_cosine": COS_FLAG, "jaccard_5gram": JAC_FLAG},
          "flagged_pairs": sorted(pairs, key=lambda p: -p["tfidf_cosine"]), "closest_per_alert": top,
          "hint_word_hits": hint_hits}
(exp / "checks").mkdir(exist_ok=True)
(exp / "checks" / "dup_check_report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
print(json.dumps(report, indent=1))
