"""Update HANDOFF.md after batch 9 (final increment, 300 reached). Each replacement must match exactly once."""
import json, sys
from pathlib import Path

D = Path(sys.argv[1])
H = D / "HANDOFF.md"
s = H.read_text(encoding="utf-8")

def rep(a, b):
    global s
    n = s.count(a)
    assert n == 1, f"expected 1 match, got {n}: {a[:70]!r}"
    s = s.replace(a, b)

rep("- Stage 2, batch 8 (35 alerts, C 23 / D 12): done and checked 2026-11-13, waiting for the user's review.\n",
    "- Stage 2, batch 8 (35 alerts, C 23 / D 12): approved 2026-11-13 (keep the sub-cluster placements of C054 and C055).\n"
    "- Stage 2, batch 9 (33 alerts, A 11 / B 11 / D 11): done and checked 2026-11-13, waiting for the user's review.\n"
    "- Batch 9 detail: boundary 10/33 (30.3%), Incident 18 / Exercise 15, non_adversarial 0 (all adversarial, as asked).\n"
    "  Checks: no issues, no hint words, no flagged pairs, highest similarity 0.232. Only warning is the known D007 ~ RPT-A06.\n"
    "- Non-adversarial share (computed 2026-11-13): the 135: 6/135 = 4.4% (all D). New set after batch 9: 56/300 = 18.7%\n"
    "  (A 3, B 15, C 18, D 20). Combined 62/435 = 14.3%. Within the user's ceiling of about 20-25%.\n"
    "- non_adversarial convention (clarified): True only for no-attacker cases (accidents, misbehaviour, exposures with no\n"
    "  attacker) and authorised AI-as-tester work (e.g. D012, D044, D049, D050, D057, A064). Research demonstrations of an\n"
    "  attack stay False. Batches 2-6 followed this; batches 7-8 set True on about 28 research demos (A053, A058, B045-B048,\n"
    "  B052, B054-B059, B061-B064, C056, C057, C064, C065, C071, C073, D053, D056, D058, D059, D061). OPEN QUESTION for the\n"
    "  user: relabel those to False (share would fall to about 28/300 = 9.3%)? Not changed, because batches 7-8 are approved.\n")

rep("- **Total so far: 267. A 64 / B 64 / C 75 / D 64.**\n", "- **Total: 300. A 75 / B 75 / C 75 / D 75.** Stage 2 generation is complete.\n")
rep("- **Target: 300 total, 75 per category.** Remaining: **A 11, B 11, C 0, D 11 (33).** C is complete at 75.\n"
    "  Next: batch 9 = A 11, B 11, D 11 to finish at 300 (75 per category), as the user planned.\n",
    "- **Target: 300 total, 75 per category - reached.** Remaining: none. Next step is the user's review of batch 9\n"
    "  and the non_adversarial relabel question; no further batches are planned.\n")
rep("- Next free IDs: `EXP500-A065`, `EXP500-B065`, `EXP500-D065` (C is full; next would be `EXP500-C076`).\n",
    "- Next free IDs (only if more are ever added): `EXP500-A076`, `EXP500-B076`, `EXP500-C076`, `EXP500-D076`.\n")
rep("- Running Incident / Exercise split (267): Incident 122, Exercise 145.\n",
    "- Incident / Exercise split (300, recounted from the answer keys): Incident 138, Exercise 162.\n"
    "  (The earlier running figure of 122/145 for 267 was off by two; the answer keys give 120/147 before batch 9.)\n")

rep("C071, C075) are AT the cap - use no more. Legit Security 3, Grok/xAI-related 4 (C050, C052, C068, D060).\n",
    "C071, C075) are AT the cap - use no more. Legit Security 3, Grok/xAI-related 4 (C050, C052, C068, D060).\n"
    "  After batch 9: HiddenLayer 5 (B007, B043, B059, B068, D069) and Grok/xAI-related 5 (+B075) are AT the cap;\n"
    "  Oligo 4 (+B069), Tenable 4 (+D068), LayerX 4 (+D075), NeuralTrust 3 (+B067), Kaspersky 2, ESET 2.\n")

rows = []
for line in (D / "source_notes_batch9.csv").read_text(encoding="utf-8").splitlines()[1:]:
    pass
import csv
with open(D / "source_notes_batch9.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        rows.append(f"| {r['id'].replace('EXP500-', '')} | {r['source_id']} | {r['url']} |\n")
anchor = "| D064 | P-MEINKE-2024-IN-CONTEXT-SCHEMING | https://arxiv.org/abs/2412.04984 |\n"
rep(anchor, anchor + "".join(rows))

notes = """Batch 9 notes:
- Batch 9 = A 11 / B 11 / D 11 (33 alerts), all adversarial. Boundary 10/33 (30.3%): A/C 1 (A068 Wolf News avatars),
  A/B 1 (A071 GitVenom repos), B/out-of-scope 1 (B065 Linwei Ding), B/C 1 (B068 TokenBreak), B/D 2 (D065 PromptPwnd,
  D069 CopyPasta), C/D 2 (D068 HackedGPT memory, D073 Pentera synced preferences), A/D 2 (D070 Mexico agencies via
  Claude Code, D071 CyberStrikeAI/FortiGate). Incident 18 / Exercise 15.
- D071 merges the Amazon FortiGate report and the Team Cymru CyberStrikeAI follow-up into one alert (same campaign).
- Replaced before writing after run_checks flagged true duplicates: Hugging Face Spaces secrets (= B021) -> B073 Keras
  safe_mode bypasses; Singapore deepfake Zoom CFO (= A027) -> A075 Wiles voice impersonation (A045 Rubio is a separate case).
- Skipped: Pikesville principal audio (already used), DockerDash (same product as D039 Pillar Ask Gordon), Codex CLI
  CVE-2025-61260 (repo-config attack, would be B by the MCPoison precedent), OpenClaw CVE-2026-25253 (same product as D072),
  CopyCop (same actor as Storm-1516, A072), xAI Grok items beyond the cap.
- All 33 sources web-verified this session. Checks after batch 9: no issues, no hint words, no flagged pairs; highest
  similarity 0.232.

"""
rep("\nRejected because the 135 already cover them:", "\n" + notes + "Rejected because the 135 already cover them:")
H.write_text(s, encoding="utf-8", newline="\n") if False else H.write_bytes(s.encode("utf-8"))
print("HANDOFF.md updated")
