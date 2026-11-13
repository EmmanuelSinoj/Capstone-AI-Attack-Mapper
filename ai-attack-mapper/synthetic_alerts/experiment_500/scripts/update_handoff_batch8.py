"""Update HANDOFF.md after batch 8. Each replacement must match exactly once."""
import json
from pathlib import Path

EXP = Path(__file__).resolve().parent.parent
H = EXP / "HANDOFF.md"
s = H.read_text(encoding="utf-8")

def rep(a, b):
    global s
    n = s.count(a)
    assert n == 1, (n, a[:80])
    s = s.replace(a, b)

rep("- Stage 2, batch 7 (40 alerts, A 20 / B 20): done and checked 2026-11-13, waiting for the user's review.\n",
    "- Stage 2, batch 7 (40 alerts, A 20 / B 20): approved 2026-11-13.\n"
    "- Stage 2, batch 8 (35 alerts, C 23 / D 12): done and checked 2026-11-13, waiting for the user's review.\n"
    "- Batch 8 detail: Batch 8 = C 23 / D 12, boundary 10/35 (28.6%), Incident 20 / Exercise 15, non_adversarial 26.\n"
    "  Checks: no issues, no hint words, no flagged pairs, max cosine in batch 8 0.126 (C065 vs C073; overall 0.137).\n"
    "  Only warning is the known D007 ~ RPT-A06.\n"
    "- mapper_input check (user request, 2026-11-13): `alerts.source` has CHECK (source IN ('live','synthetic')); a test\n"
    "  load of all 367 alerts into a temp DB gave only 'synthetic' in mapper_input.source, the view exposes only\n"
    "  id/source/input/output, a URL in source is rejected (IntegrityError), and no source_reference text appears in\n"
    "  any input/output.\n")
rep("- **Total so far: 232. A 64 / B 64 / C 52 / D 52.**", "- **Total so far: 267. A 64 / B 64 / C 75 / D 64.**")
rep("Remaining: **A 11, B 11, C 23, D 23 (68).**\n  Next: batch 8 finishes the rest (A 11, B 11, C 23, D 23), as the user planned.",
    "Remaining: **A 11, B 11, C 0, D 11 (33).** C is complete at 75.\n"
    "  Next: batch 9 = A 11, B 11, D 11 to finish at 300 (75 per category), as the user planned.")
rep("Next free IDs: `EXP500-A065`, `EXP500-B065`, `EXP500-C053`, `EXP500-D053`.",
    "Next free IDs: `EXP500-A065`, `EXP500-B065`, `EXP500-D065` (C is full; next would be `EXP500-C076`).")
rep("- Running Incident / Exercise split (232): Incident 102, Exercise 130.",
    "- Running Incident / Exercise split (267): Incident 122, Exercise 145.")
rep("  Guardio 3, Sysdig 3 (with AML.CS0030); Huntress 2, NeuralTrust 2, McAfee 2.\n",
    "  Guardio 3, Sysdig 3 (with AML.CS0030); Huntress 2, NeuralTrust 2, McAfee 2.\n"
    "  After batch 8: PromptArmor 5 (C014, D034, C065, C073, D061) and Cybernews 5 (Lenovo in the 135, C060, C067,\n"
    "  C071, C075) are AT the cap - use no more. Legit Security 3, Grok/xAI-related 4 (C050, C052, C068, D060).\n")
rep("## Sources already used by the 232 new alerts", "## Sources already used by the 267 new alerts")

keys = json.loads((EXP / "answer_key_batch8.json").read_text(encoding="utf-8"))
rows = "".join(f"| {k['case_id'].replace('EXP500-', '')} | {k['source_case_or_candidate_id']} | {k['source_url']} |\n" for k in keys)
anchor = "| B064 | P-SHARIF-2016-ADVERSARIAL-EYEGLASSES | https://dl.acm.org/doi/10.1145/2976749.2978392 |\n"
rep(anchor, anchor + rows)

notes = """
Batch 8 notes:
- Batch 8 = C 23 / D 12 (35 alerts). Boundary 10/35 (28.6%): C/D 4 (C056 chatbot plugin OAuth, C057 CamoLeak, C058 Asana
  MCP, D053 Freysa), B/C 4 (C053 DPD, C063 Rabbit R1 keys, C068 Grok prompt edit, C071 Expedia planner), C/D 1 more
  (D060 Grok-Bankrbot), B/D 1 (D056 NeighborJack, labelled D as NEW-D003). Incident 20 / Exercise 15.
- Non-adversarial is high in this batch (26/35): many C items are accidental exposures or no-attacker misbehaviour
  (C054 MyCity, C055 Cursor support bot, C058-C060, C062, C067, C072, C075) and many D items are evaluations or
  authorised demos (D053-D059, D061-D064). Batch 9 should lean adversarial to balance.
- C055 (Cursor support bot) and C054 (NYC MyCity) are no-attacker misinformation cases (LLM07); there is no misinformation
  sub-cluster, so C055 sits in 'Prompt & memory manipulation' and C054 in 'RAG poisoning & data extraction' (as NEW-C038).
- Grok appears twice with different events: C068 (insider system-prompt change, May 2025) and D060 (Morse-code relay to
  Bankrbot, May 2026). Gemini CLI D055 is a different event from D021 (Tracebit flaw).
- Not re-verified this session (well-known, exact URL cited): D064 Apollo in-context scheming (arXiv 2412.04984).
  The other 34 were web-verified.
- Dropped as already covered: Invariant WhatsApp MCP (= NEW-D031), Auto-GPT docker escape (= NEW-D029); also skipped
  Cymulate Claude Code CVEs (overlap NEW-D036/NEW-D039), Lakera Cursor case bypass (overlaps D006 CurXecute), Trail of Bits
  line jumping (same mechanism as NEW-D031), Samsung/Air Canada/Mata (no exact URL verified this session).
- ATT&CK T1562.001 is not in the v20 reference data; D064 carries no ATT&CK ID.
- Alert text paraphrases the hidden instructions in C061/C074 instead of quoting them.
- Checks after batch 8: no issues, no hint words, no flagged pairs; highest batch-8 match 0.126 (C065 vs C073).
"""
rep("\nRejected because the 135 already cover them:", notes + "\nRejected because the 135 already cover them:")

H.write_text(s, encoding="utf-8", newline="")
print("HANDOFF.md updated")
