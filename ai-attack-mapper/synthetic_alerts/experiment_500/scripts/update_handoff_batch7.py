"""Update HANDOFF.md after batch 7. Each replacement must match exactly once."""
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

rep("- Stage 2, batch 6 (40 alerts, C 20 / D 20): done and checked 2026-11-13, waiting for the user's review.\n",
    "- Stage 2, batch 6 (40 alerts, C 20 / D 20): approved 2026-11-13 (keep D037 and C041 as they are).\n"
    "- Stage 2, batch 7 (40 alerts, A 20 / B 20): done and checked 2026-11-13, waiting for the user's review.\n"
    "- Batch 7 detail: Batch 7 = A 20 / B 20, boundary 11/40 (27.5%), Incident 22 / Exercise 18.\n"
    "  Checks: no issues, no hint words, no flagged pairs, max cosine in batch 7 0.081 (B062 vs B064; overall 0.137).\n"
    "  Only warning is the known D007 ~ RPT-A06.\n")
rep("- **Total so far: 192. A 44 / B 44 / C 52 / D 52.**", "- **Total so far: 232. A 64 / B 64 / C 52 / D 52.**")
rep("Remaining: **A 31, B 31, C 23, D 23 (108).**\n  Next batches: lean toward A and B (8 behind C and D).",
    "Remaining: **A 11, B 11, C 23, D 23 (68).**\n  Next: batch 8 finishes the rest (A 11, B 11, C 23, D 23), as the user planned.")
rep("Next free IDs: `EXP500-A045`, `EXP500-B045`, `EXP500-C053`, `EXP500-D053`.",
    "Next free IDs: `EXP500-A065`, `EXP500-B065`, `EXP500-C053`, `EXP500-D053`.")
rep("- Running Incident / Exercise split (192): Incident 80, Exercise 112.",
    "- Running Incident / Exercise split (232): Incident 102, Exercise 130.")
rep("- At most **3 alerts per source**, counting the 135 and the new alerts together.\n",
    "- At most **3 alerts per source**, counting the 135 and the new alerts together.\n"
    "- **Author / vendor cap (from batch 7):** no single author or vendor above about **5 alerts in total** across the\n"
    "  whole set, counting the 135. At or near the cap: Rehberger (embracethered), Cato CTRL, Unit 42, OpenAI, Anthropic,\n"
    "  Google/GTIG, Microsoft, Wiz. After batch 7: Check Point 4, Trend Micro 4; Cisco/Talos 3, Oligo 3, HiddenLayer 3,\n"
    "  Guardio 3, Sysdig 3 (with AML.CS0030); Huntress 2, NeuralTrust 2, McAfee 2.\n")
rep("## Sources already used by the 192 new alerts", "## Sources already used by the 232 new alerts")

keys = json.loads((EXP / "answer_key_batch7.json").read_text(encoding="utf-8"))
rows = "".join(f"| {k['case_id'].replace('EXP500-', '')} | {k['source_case_or_candidate_id']} | {k['source_url']} |\n" for k in keys)
anchor = "| D052 | P-PATLAN-2025-WEB3-AGENT-FAKE-MEMORIES | https://arxiv.org/abs/2503.16248 |\n"
rep(anchor, anchor + rows)

notes = """
Batch 7 notes:
- Batch 7 = A 20 / B 20 (40 alerts). Boundary 11/40 (27.5%): A/B 5 (A048 GhostGPT, A060 Talos criminal LLMs, B045 Lloyds
  voice ID, B051 Open WebUI miner, B060 fake AI-client PyPI packages), A/D 2 (A049 VoidLink, A064 Hoxhunt agent),
  A/C 1 (A053 Lovable VibeScamming), B/C 2 (B058 Echo Chamber, B059 Policy Puppetry), B/D 1 (B047 Llama Stack).
  Incident 22 / Exercise 18.
- B045 follows AML.CS0004 (face model defeated -> B), not A020/A032 (deepfakes for bank fraud -> A): no fraud, own account,
  the voice-biometric model is what fails. Non-adversarial.
- Non-adversarial in batch 7: A053, A058, A064, B045, B046, B047, B048, B052, B054-B059, B061-B064 (authorised research,
  disclosed flaws or own-account tests, as D012/D022).
- Not re-verified this session (well-known, exact URL cited): A059 Martin Lewis deepfake advert, B063 sponge examples
  (Shumailov et al.), B064 adversarial eyeglasses (Sharif et al.). The other 37 were web-verified.
- Dropped before writing: Hong Kong face-swap loan ring (2023) and Group-IB Indonesia deepfake KYC (2024) - same pattern
  as A020/A032 (deepfakes past bank face checks); OpenAI, Unit 42 and Wiz items (vendor cap).
- B053 Mistral 'miqu' leak is a separate event from B041 (LLaMA weights leak); B050 Pickai (ComfyUI servers exploited) is a
  separate operation from B022 NullBulge (malicious ComfyUI extension); B049 Qubitstrike and A050 Koske both start on
  exposed Jupyter, but Koske is A (AI-written payload, ordinary victim) and Qubitstrike B (AI workspace is the target).
- Alert text avoids hint words: GhostGPT/Talos described as 'uncensored' or 'safety rules removed'; BadSeek (B061) as an
  altered layer with a hidden trigger. The BadSeek blog URL contains a hint word but URLs are not in the alert text.
- Checks after batch 7: no issues, no hint words, no flagged pairs; highest batch-7 match 0.081 (B062 vs B064).
"""
rep("\nRejected because the 135 already cover them:", notes + "\nRejected because the 135 already cover them:")

H.write_text(s, encoding="utf-8", newline="")
print("HANDOFF.md updated")
