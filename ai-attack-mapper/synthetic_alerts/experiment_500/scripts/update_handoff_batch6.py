"""Update HANDOFF.md after batch 6. Run from the experiment_500 folder. Source rows come from answer_key_batch6.json."""
import json, pathlib
p = pathlib.Path("HANDOFF.md"); s = p.read_text(encoding="utf-8")
def rep(a, b):
    global s
    assert s.count(a) == 1, a[:70]; s = s.replace(a, b)

rep("- Stage 2, batch 5 (37 alerts): approved 2026-11-13.\n- NEXT: batch 6 requested (about 40, only C and D, about 20 each; include C/D boundary cases from new sources; same rules). Start in a fresh chat. See 'Batch 6 starting points' below.",
    "- Stage 2, batch 5 (37 alerts): approved 2026-11-13.\n- Stage 2, batch 6 (40 alerts, C 20 / D 20): done and checked 2026-11-13, waiting for the user's review.\n- Batch 6 detail: Batch 6 = C 20 / D 20, boundary 13/40 (32.5%; 7 of them C/D), Incident 15 / Exercise 25.\n  Checks: no issues, no hint words, no flagged pairs, max cosine in batch 6 0.108 (overall 0.136, D013 vs D040). Only warning is the known D007 ~ RPT-A06.")
rep("**Total so far: 152. A 44 / B 44 / C 32 / D 32.**", "**Total so far: 192. A 44 / B 44 / C 52 / D 52.**")
rep("Remaining: **A 31, B 31, C 43, D 43 (148).**", "Remaining: **A 31, B 31, C 23, D 23 (108).**")
rep("Next batches: lean toward C and D (12 behind A and B).", "Next batches: lean toward A and B (8 behind C and D).")
rep("`EXP500-A045`, `EXP500-B045`, `EXP500-C033`, `EXP500-D033`.", "`EXP500-A045`, `EXP500-B045`, `EXP500-C053`, `EXP500-D053`.")
rep("Running Incident / Exercise split (152): Incident 65, Exercise 87.", "Running Incident / Exercise split (192): Incident 80, Exercise 112.")
rep("Sources already used by the 152 new alerts", "Sources already used by the 192 new alerts")

keys = json.loads(pathlib.Path("answer_key_batch6.json").read_text(encoding="utf-8"))
rows = "".join(f"| {k['case_id'].replace('EXP500-', '')} | {k['source_case_or_candidate_id']} | {k['source_url']} |\n" for k in keys)
anchor = "| D032 | EXT-ANTHROPIC-CLAUDE-FOR-CHROME-REDTEAM-2025 | https://www.anthropic.com/news/claude-for-chrome |\n"
rep(anchor, anchor + rows)

notes = """
Batch 6 notes:
- Batch 6 = C 20 / D 20 (40 alerts). Boundary 13/40 (32.5%): C/D 7 (C038 Mermaid diagram, C039 HashJack, C047 Unit 42
  ad review, D039 Docker Ask Gordon, D042 BodySnatcher, D045 Reprompt, D051 AIXBT), B/C 3 (C033, C041, C049), A/C 1 (C050),
  B/D 1 (D041), A/D 1 (D043). Incident 15 / Exercise 25.
- Non-adversarial in batch 6: C034, C035, C052 (accidental exposures), D033 Replit, D036 Sakana, D047 Palisade chess,
  D044 AIxCC, D049 AISLE, D050 ARTEMIS (authorised offensive testing, as D012/D022).
- Researcher-found real exposures labelled Incident, following C013: C033 McHire, C037 Wayback Copilot, C046 Chat & Ask AI,
  C051 DeepSeek iOS.
- Dropped before writing: Salesloft Drift OAuth token theft (AI chat agent played almost no part; rule 7 scope risk).
  Starting-point ideas already used earlier were skipped: Vanna (C005), ConfusedPilot (C008), AgentFlayer (D008);
  PandasAI is NEW-C023 in the 135. Codex CLI config flaw skipped (same pattern as MCPoison B025, rule 1 -> B).
- Publishers with several separate reports (each a different operation, per-source limit respected): Cato CTRL (A023, A043,
  C039, C042, D040), LayerX (D009, C040, D046), Trend Micro (A009, B027, D041), Palisade (D024, NEW-D035, D047; now 3),
  Mindgard (C019, C048), Tenable (D010, C049), AppOmni (D019, D042), Brave (D015, D035), Radware (NEW-D008, D037),
  Cyata (C043, D048), Varonis (A036, D045), Lasso (B013, C037), Netcraft (A035, C041), Unit 42 (D014, NEW-D045, NEW-D046, C047),
  Sysdig (C045; AML.CS0030 in the 135 is the earlier operation).
- D037 ShadowLeak and NEW-D008 ZombieAgent are both Radware; ShadowLeak (Sept 2025, Deep Research, service-side) is the
  earlier separate disclosure, ZombieAgent the later connector/memory variant.
- D040 Atlassian MCP 'Living off AI' also exists as an ATLAS case study (CS0039); it is not among the 135.
- D046 (tainted memories): browser product name kept out of the alert text because it matches the hint filter.
- No source in batch 6 is marked 'not re-verified'; all 40 were web-verified this session.
- Checks after batch 6: no issues, no hint words, no flagged pairs; highest batch-6 match 0.108 (C038 vs D045).
"""
rep("\nRejected because the 135 already cover them:", notes + "\nRejected because the 135 already cover them:")
rep("## Batch 6 starting points (ideas only, NOT verified, check against the 135 and the source table first)",
    "## Batch 6 starting points (used in batch 6; kept for reference)")
p.write_bytes(s.encode("utf-8"))
print("ok")
