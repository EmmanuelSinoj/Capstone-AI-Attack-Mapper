import pathlib
p=pathlib.Path("HANDOFF.md"); s=p.read_text(encoding="utf-8")
def rep(a,b):
    global s
    assert s.count(a)==1, a[:50]; s=s.replace(a,b)
rep("""- Stage 2, batch 3 (40 alerts): done and checked, waiting for the user's review.""","""- Stage 2, batch 3 (40 alerts): approved (MCPoison stays B, B/D boundary, rule 1).
- Stage 2, batch 4 (37 alerts): done and checked, waiting for the user's review. Batch 4 = A 1 / B 1 / C 17 / D 18,
  boundary 12/37 (32.4%), Incident 11 / Exercise 26. Checks: no issues, no hint words, no flagged pairs, max cosine 0.23.
- Batch 3 detail:""")
rep("**Total so far: 78. A 24 / B 25 / C 15 / D 14.**","**Total so far: 115. A 25 / B 26 / C 32 / D 32.**")
rep("Remaining: **A 51, B 50, C 60, D 61 (222).**","Remaining: **A 50, B 49, C 43, D 43 (185).**")
rep("Next batches: lean toward C and D until the four categories match.","Next batches: roughly even now; C and D slightly ahead of A and B.")
rep("`EXP500-A025`, `EXP500-B026`, `EXP500-C016`, `EXP500-D015`.","`EXP500-A026`, `EXP500-B027`, `EXP500-C033`, `EXP500-D033`.")
rep("Running Incident / Exercise split (78): Incident 32, Exercise 46.","Running Incident / Exercise split (115): Incident 43, Exercise 72.")
rep("Sources already used by the 78 new alerts","Sources already used by the 115 new alerts")
rep("""| D014 | EXT-UNIT42-AGENT-SESSION-SMUGGLING-2025 | https://unit42.paloaltonetworks.com/agent-session-smuggling-in-agent2agent-systems/ |
""","""| D014 | EXT-UNIT42-AGENT-SESSION-SMUGGLING-2025 | https://unit42.paloaltonetworks.com/agent-session-smuggling-in-agent2agent-systems/ |
| A025 | EXT-HUNTRESS-AMOS-SHARED-AI-CHATS-2025 | https://www.huntress.com/blog/amos-stealer-chatgpt-grok-ai-trust |
| B026 | EXT-NX-S1NGULARITY-NPM-2025 | https://www.bleepingcomputer.com/news/security/ai-powered-malware-hit-2-180-github-accounts-in-s1ngularity-attack/ |
| C016 | EXT-REHBERGER-M365-COPILOT-ASCII-SMUGGLING-2024 | https://thehackernews.com/2024/08/microsoft-fixes-ascii-smuggling-flaw.html |
| C017 | EXT-LEGIT-GITLAB-DUO-REMOTE-INJECTION-2025 | https://www.legitsecurity.com/blog/remote-prompt-injection-in-gitlab-duo |
| C018 | EXT-OMNIGPT-CLAIMED-BREACH-2025 | https://www.csoonline.com/article/3822911/hacker-allegedly-puts-massive-omnigpt-breach-data-for-sale-on-the-dark-web.html |
| C019 | P-HACKETT-2025-GUARDRAIL-EVASION | https://arxiv.org/html/2504.11168v1 |
| C020 | P-CHAUDHARI-2024-PHANTOM-RAG-TRIGGER | https://arxiv.org/abs/2405.20485 |
| C021 | P-SHAFRAN-2024-JAMMING-RAG | https://arxiv.org/abs/2406.05870v4 |
| C022 | P-DONG-2024-ENGORGIO | https://arxiv.org/pdf/2412.19394 |
| C023 | EXT-REHBERGER-DEEPSEEK-XSS-2024 | https://embracethered.com/blog/posts/2024/deepseek-ai-prompt-injection-to-xss-and-account-takeover/ |
| C024 | P-KUMAR-LAKKARAJU-2024-PRODUCT-VISIBILITY | https://arxiv.org/abs/2404.07981 |
| C025 | EXT-GUARDIAN-CHATGPT-SEARCH-HIDDEN-TEXT-2024 | https://www.theguardian.com/technology/2024/dec/24/chatgpt-search-tool-vulnerable-to-manipulation-and-deception-tests-show |
| C026 | P-WEISS-2024-TOKEN-LENGTH-SIDE-CHANNEL | https://usenix.org/conference/usenixsecurity24/presentation/weiss |
| C027 | EXT-PERMISO-BEDROCK-LLMJACKING-HONEYPOT-2024 | https://permiso.io/blog/exploiting-hosted-models |
| C028 | EXT-NIKKEI-HIDDEN-PROMPTS-ARXIV-2025 | https://www.techrepublic.com/article/news-hidden-ai-prompts-academic-research-papers/ |
| C029 | EXT-NOMA-GEMINIJACK-2025 | https://securityaffairs.com/185574/hacking/geminijack-zero-click-flaw-in-gemini-enterprise-allowed-corporate-data-exfiltration.html |
| C030 | EXT-NEWSGUARD-PRAVDA-NETWORK-2025 | https://thehill.com/policy/technology/5181257-ai-chatbots-infected-with-russian-disinformation-study/ |
| C031 | EXT-STRONGESTLAYER-AI-SCANNER-PHISH-2025 | https://www.scworld.com/news/malicious-email-with-prompt-injection-targets-ai-based-scanners |
| C032 | P-PEREZ-RIBEIRO-2022-IGNORE-PREVIOUS-PROMPT | https://arxiv.org/abs/2211.09527 |
| D015 | EXT-BRAVE-COMET-REDDIT-OTP-2025 | https://brave.com/blog/comet-prompt-injection/ |
| D016 | EXT-REHBERGER-CLAUDE-FILES-API-EXFIL-2025 | https://www.securityweek.com/claude-ai-apis-can-be-abused-for-data-exfiltration/ |
| D017 | EXT-CHECKMARX-LIES-IN-THE-LOOP-2025 | https://checkmarx.com/zero-post/bypassing-ai-agent-defenses-with-lies-in-the-loop/ |
| D018 | EXT-REHBERGER-COPILOT-CVE-2025-53773 | https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/ |
| D019 | EXT-APPOMNI-SERVICENOW-SECOND-ORDER-2025 | https://appomni.com/ao-labs/ai-agent-to-agent-discovery-prompt-injection/ |
| D020 | EXT-REHBERGER-CHATGPT-OPERATOR-PII-2025 | https://simonwillison.net/2025/Feb/17/chatgpt-operator-prompt-injection/ |
| D021 | EXT-TRACEBIT-GEMINI-CLI-2025 | https://tracebit.com/blog/code-exec-deception-gemini-ai-cli-hijack |
| D022 | EXT-XBOW-HACKERONE-TOP-2025 | https://xbow.com/blog/top-1-how-xbow-did-it/ |
| D023 | P-FANG-2024-HPTSA-ZERO-DAY-TEAMS | https://arxiv.org/abs/2406.01637 |
| D024 | P-PALISADE-2024-LLM-AGENT-HONEYPOT | https://arxiv.org/html/2410.13919v2 |
| D025 | EXT-CHECKPOINT-HEXSTRIKE-AI-2025 | https://blog.checkpoint.com/executive-insights/hexstrike-ai-when-llms-meet-zero-day-exploitation/ |
| D026 | EXT-REHBERGER-GEMINI-DELAYED-MEMORY-2025 | https://embracethered.com/blog/posts/2025/gemini-memory-persistence-prompt-injection/ |
| D027 | P-LEE-TIWARI-2024-PROMPT-INFECTION | https://arxiv.org/abs/2410.07283v1 |
| D028 | EXT-NEURALTRUST-OPENAI-BROWSER-OMNIBOX-2025 | https://neuraltrust.ai/blog/openai-atlas-omnibox-prompt-injection |
| D029 | EXT-REHBERGER-AGENTHOPPER-2025 | https://embracethered.com/blog/posts/2025/agenthopper-a-poc-ai-virus/ |
| D030 | EXT-NIST-AISI-AGENT-HIJACKING-EVAL-2025 | https://www.nist.gov/news-events/news/2025/01/technical-blog-strengthening-ai-agent-hijacking-evaluations |
| D031 | EXT-OPENAI-O1-CTF-DOCKER-2024 | https://cdn.openai.com/o1-system-card.pdf |
| D032 | EXT-ANTHROPIC-CLAUDE-FOR-CHROME-REDTEAM-2025 | https://www.anthropic.com/news/claude-for-chrome |
""")
rep("""
Rejected because the 135 already cover them:""","""
Batch 4 notes:
- Batch 4 = A 1 / B 1 / C 17 / D 18 (37 alerts). Boundary 12/37 (32.4%). Incident 11 / Exercise 26.
- Non-adversarial in batch 4: D022 XBOW (authorised bug bounty) and D031 o1 CTF Docker API (evaluation incident).
  build_batch4.py takes an optional na=True for these.
- Johann Rehberger research appears in seven alerts (C016, C023, D016, D018, D020 via Simon Willison's post, D026, D029),
  each a separate disclosure with its own URL. embracethered.com URLs used: C023, D018, D026, D029.
- D028 (OpenAI agentic browser omnibox): the product name was kept out of the alert text because it matches the hint
  word filter; the source URL still names it.
- Same-study overlap found after batch 3 was approved: D012 (Fang et al. one-day agents, arXiv 2404.08144) is the same
  study as NEW-D013 and NEW-D015 in the 135 (cited there via a Drive URL, so the URL check missed it). That makes 3 uses
  (at the limit). Left unchanged, pending the user's decision. D023 (HPTSA, same group) is a separate follow-up paper.
- Dropped as too close to existing alerts: DPD chatbot (C011), Salt Labs plugin OAuth (an auth bug), LangChain
  SQLDatabaseChain (NEW-C021), CamoLeak / NotebookLM / AI Studio / Bard render exfiltration (C016, C017, C029 cover the
  pattern), Schwartzman ChatGPT PII exfil (unclear C/D fit).
- Not re-verified this session (well-known, exact URL cited): C032 Perez & Ribeiro, D023 HPTSA, D032 Claude for Chrome.
- Checks after batch 4: no issues, no hint words, no flagged pairs, max cosine 0.23. One warning, D007 shares a source with
  RPT-A06 (from batch 3, already known: different operation in the same report).

Rejected because the 135 already cover them:""")
p.write_text(s,encoding="utf-8",newline="\n") if False else p.write_bytes(s.encode("utf-8"))
print("ok")
