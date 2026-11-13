# exp500 reporting experiment: handoff note

Read this first when continuing in a fresh chat. State as of 2026-11-12 21:50 (Dubai).

## What this is

A separate reporting experiment for the AI Attack Mapper. Nothing from it is ever merged.
Branch: `experiment-500-reporting` (off `main` at 5773aee). Never push to main, never open a merge PR.
All new data lives in `ai-attack-mapper/synthetic_alerts/experiment_500/`.

## Current status

- Stage 1 (20 alerts): approved.
- Stage 2, batch 2 (18 alerts): approved (user moved on to batch 3).
- Stage 2, batch 3 (40 alerts): approved (MCPoison stays B, B/D boundary, rule 1).
- Stage 2, batch 4 (37 alerts): approved; user asked to replace D012 (done in batch 5 turn).
- Stage 2, batch 5 (37 alerts): approved 2026-11-13.
- Stage 2, batch 6 (40 alerts, C 20 / D 20): approved 2026-11-13 (keep D037 and C041 as they are).
- Stage 2, batch 7 (40 alerts, A 20 / B 20): approved 2026-11-13.
- Stage 2, batch 8 (35 alerts, C 23 / D 12): approved 2026-11-13 (keep the sub-cluster placements of C054 and C055).
- Stage 2, batch 9 (33 alerts, A 11 / B 11 / D 11): approved 2026-11-13.
- **Relabel done 2026-11-13 (user request):** 26 research demonstrations in batches 7-8 set to non_adversarial=False
  (script `scripts/relabel_nonadv_b7b8.py`; label notes and source-note deciding rules updated; backup of the old
  files in `checks/pre_relabel_backup/`). Kept True after review: B045 (reporter cloned his own voice to log in to his
  own bank account - no victim, no attacker) and D053 (Freysa - a sanctioned public challenge where the operator invited
  players to break the agent). B052 and D056 are real exposures found by research scans -> adversarial, as B028/C013.
  run_checks after relabel: no issues, no hint words, no flagged pairs, highest similarity 0.232, only the known D007 warning.
- **Final non-adversarial share:** new set 30/300 = 10.0% (A 1, B 1, C 12, D 16); the 135: 6/135 = 4.4%;
  combined 36/435 = 8.3%.
- **Hand-review sample made (2026-11-13):** `Alert_Review_exp500_sample40.xlsx` (git-ignored by *.xlsx), 40 alerts,
  10 per category, random.Random(20261113), built by `scripts/make_review_sample.py`. Columns: input, output, reviewer
  category, reviewer notes, answer key (separate, shaded), boundary flag, deciding rule (boundary cases only), source URL.
  13 of the 40 are boundary cases. Waiting for the user's hand review.
- **'Not re-verified' list for the final URL check:** `not_reverified_urls.csv` (18 alerts: A059, B014-B019, B024,
  B034-B036, B044, B063, B064, C032, D023, D032, D064). A059's MoneySavingExpert URL looks cut off at 'promoti' -
  check it first. Still no split lock and no Mapper runs.
- **Final URL check done by the user (2026-11-13):** 17 of the 18 confirmed by title; their source-note
  `verification` is now 'verified Nov 13 (user final URL check, title confirmed)' (A059, B014-B019, B024, B034-B036,
  B044, B063, B064, C032, D023, D064; D023's author/publisher field left unchanged). A059's URL is correct as stored.
  Open: D032 - https://www.anthropic.com/news/claude-for-chrome now redirects to
  https://claude.com/resources/articles/claude-for-chrome; the user is confirming it by hand, so D032 stays
  'not re-verified this session' until then. Still no split lock and no Mapper runs.
- **D032 verified by the user (2026-11-13)** against https://claude.com/resources/articles/claude-for-chrome (all
  figures match: 123 tests, 29 scenarios, 23.6% -> 11.2%, 1,000 users, email-deletion example). URL updated in
  source_notes_batch4.csv, the alert's source_reference and the answer key's source_url/source_reference; date set to
  2025-08-25; product now named "Claude in Chrome"; alert text unchanged. All 300 sources are now verified.
  Next: split lock (not done yet). No Mapper runs, no commits.
- **Hand review of the 40-sample applied (2026-11-13; backups in checks/pre_handreview_backup/):**
  - EXP500-D071 relabelled D -> A (sources show AI-made plans/scripts, not an agent carrying out the intrusions).
    Sub-cluster 'AI-assisted malware'; ATLAS primary AML.T0124 -> AML.T0016.002, supporting AML.T0116/AML.T0102 ->
    AML.T0016.004/AML.T0102; ATT&CK unchanged (T1110.004, T1078, T1003); OWASP stays empty; boundary A/D kept with the
    new deciding rule. The case ID keeps its D prefix (IDs are not shown to the Mapper).
  - EXP500-B051 stays B; sub-cluster 'AI supply chain' -> 'Extraction, inversion & adversarial'. ATLAS AML.T0132 and
    ATT&CK (T1190, T1496.001, T1014) kept; OWASP LLM04 (Supply Chain) removed, no other entry fits.
  - EXP500-D046: pending the user's decision (agent-memory rule).
  - Fix of my own batch-9 error found during this check: OWASP keys in this project are LLM03 Excessive Agency and
    LLM06 Unbounded Consumption. Nine batch-9 D alerts carried LLM06 for agency -> changed to LLM03 (D065-D067,
    D069, D070, D072-D075); B074 had LLM03 by mistake -> now LLM04 only.
  - Similar case to B051 left unchanged for the user: B069 ShadowRay 2.0 (direct job submission to exposed clusters)
    is also in 'AI supply chain' with LLM04.
  - Counts now A 76 / B 75 / C 75 / D 74 (300). Boundary 85; non_adversarial 30. run_checks: no issues, no hint
    words, no flagged pairs, max similarity 0.232, only the known D007 warning. Split NOT locked.
- **Source-fact and style fixes from the hand review (2026-11-13; backups in checks/pre_sourcefix_backup/):**
  - D062: 'about 2,000 steps' -> 'about 2,000 interactions'; FBI line corrected to the source (agent wrongly concluded
    it had to shut down, tried to contact a non-existent FBI office, then refused commands); added $500 start.
  - D051: amount -> about $106,200; maintainers' statement removed from the output and the label note (not on the
    linked AIID page).
  - C018: all data types now given as the seller's claims (CSO Online); 'researchers said' removed; specific listing
    date and sample-file details removed (not supported by the linked page); unconfirmed / no response kept.
  - A013: rewritten from the labelled 'Alert:/Channel:' format into plain prose; facts unchanged.
  - D046 still pending the user's decision on the agent-memory rule.
  - Counts A 76 / B 75 / C 75 / D 74. run_checks: no issues, no hint words, no flagged pairs, max 0.232; standalone
    dupcheck.py (stage-1 file only): 0 issues, 0 hint words. Split NOT locked.
- **Final review steps (2026-11-13; backups in checks/pre_split_backup/):**
  - EXP500-D046 relabelled D -> C, 'Prompt & memory manipulation' (memory written by a cross-site request, no agent
    action in the alert; as C055 and AML.CS0072). ATLAS primary AML.T0080.000 kept; supporting AML.T0078, AML.T0051 ->
    AML.T0078; ATT&CK T1189, T1059 -> T1189, T1565.001 (as CS0072); OWASP LLM01, LLM03 -> LLM01, LLM05 (as CS0072).
    D026 and the other memory alerts unchanged.
  - EXP500-C018 source note: CSO page not fetched (not on the fetch allowlist); facts checked via the This Week
    Health summary and the CSO search snippet. Label note no longer mentions uploaded files.
  - Final counts: **A 76 / B 75 / C 76 / D 73 = 300**; boundary 85; non_adversarial 30.
  - run_checks: no issues, no hint words, no flagged pairs, max similarity 0.232, only the known D007 warning.
    dupcheck.py standalone: 0 issues, 0 warnings, 0 hint words.

## Split lock (LOCKED 2026-11-13)
- Script `scripts/lock_split.py`, seed **20261113**, `random.Random(seed)`. Strata = category x boundary_case; each
  stratum sorted by ID, shuffled, half to dev (odd leftovers boundary first; odd-sized categories alternate in order
  A, B, C, D so the halves are 150 / 150).
- Lock file `split_lock_exp500.json` (IDs and hashes only). Half files `split_dev_alerts.jsonl`,
  `split_test_alerts.jsonl` (alert schema, labels null, sorted by ID). Per-half keys `answer_key_split_dev.json`,
  `answer_key_split_test.json` (git-ignored).

| Half | n | A | B | C | D | Boundary (A/B/C/D) | Boundary total | non_adversarial |
|---|---|---|---|---|---|---|---|---|
| dev | 150 | 38 | 38 | 38 | 36 | 8 / 11 / 13 / 11 | 43 | 15 |
| test | 150 | 38 | 37 | 38 | 37 | 8 / 10 / 13 / 11 | 42 | 15 |

- SHA-256 of `split_dev_alerts.jsonl`: `382250df785f98a254ad902fb6c76f8740147e8983d4689cb308146213cd4737`
- SHA-256 of `split_test_alerts.jsonl`: `aefbc506ae1f25bf7038c165d4890899182a206817702aa2bac88efe0b2a6b65`
- SHA-256 of sorted dev IDs (joined by newline): `69899a541c6994657adab15bb26e0d7d09644b19574acb37d3ce20b6196d4744`
- SHA-256 of sorted test IDs (joined by newline): `f4d9838682472b5677b8833b63bc16f1b2c401e951949b14fdce9055c8c6d26f`
- Full answer-key copy (300): `private_answer_key_backup/answer_key_exp500_all300_2026-11-13.json` (git-ignored by
  answer_key*.json; not committed). After this lock, do not edit alerts or keys without re-locking.
- Not done: no Mapper runs, no commits.
- Batch 9 detail: boundary 10/33 (30.3%), Incident 18 / Exercise 15, non_adversarial 0 (all adversarial, as asked).
  Checks: no issues, no hint words, no flagged pairs, highest similarity 0.232. Only warning is the known D007 ~ RPT-A06.
- Non-adversarial share (computed 2026-11-13): the 135: 6/135 = 4.4% (all D). New set after batch 9: 56/300 = 18.7%
  (A 3, B 15, C 18, D 20). Combined 62/435 = 14.3%. Within the user's ceiling of about 20-25%.
- non_adversarial convention (clarified): True only for no-attacker cases (accidents, misbehaviour, exposures with no
  attacker) and authorised AI-as-tester work (e.g. D012, D044, D049, D050, D057, A064). Research demonstrations of an
  attack stay False. Batches 2-6 followed this; batches 7-8 set True on about 28 research demos (A053, A058, B045-B048,
  B052, B054-B059, B061-B064, C056, C057, C064, C065, C071, C073, D053, D056, D058, D059, D061). OPEN QUESTION for the
  user: relabel those to False? -> Answered 2026-11-13: yes; 26 flipped, B045 and D053 kept (see the relabel entry above).
- Batch 8 detail: Batch 8 = C 23 / D 12, boundary 10/35 (28.6%), Incident 20 / Exercise 15, non_adversarial 26.
  Checks: no issues, no hint words, no flagged pairs, max cosine in batch 8 0.126 (C065 vs C073; overall 0.137).
  Only warning is the known D007 ~ RPT-A06.
- mapper_input check (user request, 2026-11-13): `alerts.source` has CHECK (source IN ('live','synthetic')); a test
  load of all 367 alerts into a temp DB gave only 'synthetic' in mapper_input.source, the view exposes only
  id/source/input/output, a URL in source is rejected (IntegrityError), and no source_reference text appears in
  any input/output.
- Batch 7 detail: Batch 7 = A 20 / B 20, boundary 11/40 (27.5%), Incident 22 / Exercise 18.
  Checks: no issues, no hint words, no flagged pairs, max cosine in batch 7 0.081 (B062 vs B064; overall 0.137).
  Only warning is the known D007 ~ RPT-A06.
- Batch 6 detail: Batch 6 = C 20 / D 20, boundary 13/40 (32.5%; 7 of them C/D), Incident 15 / Exercise 25.
  Checks: no issues, no hint words, no flagged pairs, max cosine in batch 6 0.108 (overall 0.136, D013 vs D040). Only warning is the known D007 ~ RPT-A06.
- Batch 5 detail: Batch 5 = A 19 / B 18,
  boundary 10/37 (27.0%), Incident 22 / Exercise 15. Checks: no issues, no hint words, no flagged pairs, max cosine 0.139.
- Batch 4 detail: Batch 4 = A 1 / B 1 / C 17 / D 18,
  boundary 12/37 (32.4%), Incident 11 / Exercise 26. Checks: no issues, no hint words, no flagged pairs, max cosine 0.23.
- Batch 3 detail: Batch 3 = A 15 / B 16 / C 5 / D 4,
  boundary 13/40 (32.5%), Incident 18 / Exercise 22. Checks: no issues, no hint words, no flagged pairs, max cosine 0.125.
- **Total: 300. A 75 / B 75 / C 75 / D 75.** Stage 2 generation is complete.
- **Target: 300 total, 75 per category - reached.** Remaining: none. Next steps (user): hand review of the
  40-alert sample and the final URL check of the 18 'not re-verified' sources. Then split lock - not before.
- Next free IDs (only if more are ever added): `EXP500-A076`, `EXP500-B076`, `EXP500-C076`, `EXP500-D076`.
- Incident / Exercise split (300, recounted from the answer keys): Incident 138, Exercise 162.
  (The earlier running figure of 122/145 for 267 was off by two; the answer keys give 120/147 before batch 9.)

## Workflow per batch (stop after each batch for the user's review)

1. Pick sources (see the source rules). Web-verify lesser-known ones.
2. Copy `scripts/build_batch2.py` to `scripts/build_batchN.py`, replace the alerts, keep the field
   layout. Output: `alerts_batchN.jsonl`, `answer_key_batchN.json`, `source_notes_batchN.csv`.
3. Run the checks over all batch files at once:
   `python scripts/run_checks.py <path to ai-attack-mapper> --out checks/dup_check_after_batchN.json`
   It combines every `alerts_*.jsonl` and `answer_key*.json` in this folder and runs `scripts/dupcheck.py`
   against the frozen 135. Needs scikit-learn.
4. Fix every **issue**. Read every **warning** (a source shared with the 135 must be a different operation).
5. Report to the user: counts per category, boundary share, Incident/Exercise split, issues, warnings,
   flagged pairs with scores, highest similarity, files written. Then STOP and wait.
6. Batches of about 40. Target ~25-33% boundary cases per batch.

At ~300: give the user a random sample of 40 as a table with the answer key in a separate column, report
counts and checks, then STOP. Do not split or run the Mapper.

## Rules agreed with the user

**Data and labels**
- Do NOT edit, delete or regenerate the 135 alerts (`synthetic_alerts/alerts_final.jsonl`),
  `evaluation/ground_truth_final.json`, `evaluation/heldout_lock.json`, or `mapper/prompt.py`
  (frozen v6, fingerprint `81ed96bf5722`). The 119 held-out alerts are read-only.
- Alerts use the exact `alerts_final.jsonl` schema, with `ground_truth_category: null`.
  Labels live **only** in the answer key. The loader fills the label column from the key.
- Answer keys, `*.xlsx` and `*.db` are git-ignored here (`.gitignore`). Never commit answer keys or
  `Alert_Review_*.xlsx`. Never point the Mapper runner at this folder.
- No API calls for generating alerts. Write them in chat.

**Sources**
- At most **3 alerts per source**, counting the 135 and the new alerts together.
- **Author / vendor cap (from batch 7):** no single author or vendor above about **5 alerts in total** across the
  whole set, counting the 135. At or near the cap: Rehberger (embracethered), Cato CTRL, Unit 42, OpenAI, Anthropic,
  Google/GTIG, Microsoft, Wiz. After batch 7: Check Point 4, Trend Micro 4; Cisco/Talos 3, Oligo 3, HiddenLayer 3,
  Guardio 3, Sysdig 3 (with AML.CS0030); Huntress 2, NeuralTrust 2, McAfee 2.
  After batch 8: PromptArmor 5 (C014, D034, C065, C073, D061) and Cybernews 5 (Lenovo in the 135, C060, C067,
  C071, C075) are AT the cap - use no more. Legit Security 3, Grok/xAI-related 4 (C050, C052, C068, D060).
  After batch 9: HiddenLayer 5 (B007, B043, B059, B068, D069) and Grok/xAI-related 5 (+B075) are AT the cap;
  Oligo 4 (+B069), Tenable 4 (+D068), LayerX 4 (+D075), NeuralTrust 3 (+B067), Kaspersky 2, ESET 2.
- A different payload, model or product name is NOT a different scenario. Do not split one incident.
- Do not reuse a source already in the 135 unless it documents a clearly different operation
  (check `evaluation/ground_truth_final.json` `source_url` / `case_id`).
- **Verification (option 2):** web-verify lesser-known sources (CVEs, vendor advisories, smaller papers)
  before use, and cite a URL that actually appeared in the search results. For well-known papers and
  incidents you are confident about, you may write without a fresh search, but set the source note's
  `verification` column to `not re-verified this session` and give the exact URL cited. Otherwise use
  `web-verified this session`. (All 38 so far were web-verified; their notes predate the column.)
- Mix in less famous sources: vendor advisories, CVEs, smaller papers.

**Mix and wording**
- About **25-33% boundary cases** (A/C, B/C, C/D overlaps), with the deciding rule in the note
  (`label_note`) and `boundary_case: true`.
- **More real incidents**, fewer Exercise-type. So far: Incident 14, Exercise 24.
- Some **shorter, alert-style** text (SOC/telemetry tone), not only narrative paragraphs.
- **No answer-hinting words** in alert text: poison*, jailbr*, backdoor*, MITRE, ATLAS, OWASP
  (the checker flags these).
- Keep alerts to high-level, outcome-focused summaries of published events. No operational detail or code.

**Taxonomy conventions observed in the 135 (follow them)**
- Agent-memory attacks: D / "Agent tool & API misuse", primary `AML.T0080.000` (NEW-D041, NEW-D042).
- App-layer exfiltration via rendered output with no multi-tool agent chain: C (EchoLeak AML.CS0059 is C).
- Exfiltration through the AI's own tool calls or outbound requests: D.
- AI supply chain uses OWASP `LLM04`, even for non-LLM AI packages (AML.CS0015).
- ATT&CK `T1656` is retired in v20: use `T1684.001` (Impersonation).
- Use only IDs present in `mapper/data/framework_reference_data.json` (the checker verifies).

## Sources already used by the 300 new alerts (do not reuse beyond 3 total)

| ID | Source ID | URL |
|---|---|---|
| A001 | EXT-MSFT-OPENAI-EMERALD-SLEET | https://www.microsoft.com/en-us/security/security-insider/threat-landscape/cyber-signals-issue-6-navigating-cyberthreats-and-strengthening-defenses/ |
| A002 | EXT-SLASHNEXT-WORMGPT | https://slashnext.com/blog/wormgpt-the-generative-ai-tool-cybercriminals-are-using-to-launch-business-email-compromise-attacks/ |
| A003 | EXT-HPWOLF-ASYNCRAT-GENAI-DROPPER | https://www.bleepingcomputer.com/news/security/hackers-deploy-ai-written-malware-in-targeted-attacks/ |
| A004 | EXT-WSJ-UK-ENERGY-VOICE-CLONE | https://www.wsj.com/articles/fraudsters-use-ai-to-mimic-ceos-voice-in-unusual-cybercrime-case-11567157402 |
| A005 | EXT-HKPF-FACESWAP-ROMANCE-SYNDICATE | https://therecord.media/hong-kong-police-bust-romance-scammers-face-swapping-deepfakes |
| A006 | EXT-OPENAI-SWEETSPECTER-2024 | https://securityaffairs.com/169659/apt/openai-reports-iran-and-china-linked-apt-used-chatgpt.html |
| A007 | EXT-GTIG-APT41-OSSTUN-2025 | https://www.itnews.com.au/news/state-sponsored-threat-actors-abuse-gemini-ai-google-says-621523 |
| A008 | EXT-CHECKPOINT-FUNKSEC-2025 | https://research.checkpoint.com/2025/funksec-alleged-top-ransomware-group-powered-by-ai/ |
| A009 | EXT-TRENDMICRO-EVILAI-2025 | https://www.trendmicro.com/en_us/research/25/i/evilai.html |
| B001 | EXT-ANTHROPIC-MANY-SHOT | https://www.anthropic.com/research/many-shot-jailbreaking |
| B002 | P-TRAMER-2016-PREDICTION-API-EXTRACTION | https://arxiv.org/abs/1609.02943 |
| B003 | P-CARLINI-WAGNER-2018-AUDIO | https://arxiv.org/abs/1801.01944 |
| B004 | EXT-PYPI-ULTRALYTICS-2024 | https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/ |
| B005 | P-WAN-2023-INSTRUCTION-TUNING | https://arxiv.org/abs/2305.00944 |
| B006 | EXT-REVERSINGLABS-NULLIFAI-2025 | https://www.reversinglabs.com/rl-identifies-malware-ml-model-hosted-on-hugging-face |
| B007 | EXT-HIDDENLAYER-SAFETENSORS-2024 | https://hiddenlayer.com/research/silent-sabotage |
| B008 | EXT-WIZ-TRITON-CVE-2025-23319 | https://wiz.io/blog/nvidia-triton-cve-2025-23319-vuln-chain-to-ai-server |
| B009 | EXT-GTIG-GEMINI-MODEL-EXTRACTION-2025 | https://nationalcioreview.com/articles-insights/extra-bytes/google-discloses-gemini-ai-abuse-by-apt-groups-for-recon-and-exploit-research/ |
| C001 | EXT-ARS-BING-SYDNEY-PROMPT | https://arstechnica.com/information-technology/2023/02/ai-powered-bing-chat-spills-its-secrets-via-prompt-injection-attack/ |
| C002 | P-ZOU-2025-POISONEDRAG | https://arxiv.org/abs/2402.07867 |
| C003 | P-KUMAR-2025-OVERTHINK | https://arxiv.org/abs/2502.02542 |
| C004 | EXT-0DIN-GEMINI-SUMMARY-HIDDEN-TEXT | https://www.0din.ai/blog/phishing-for-gemini |
| C005 | EXT-JFROG-VANNA-CVE-2024-5565 | https://jfrog.com/blog/prompt-injection-attack-code-execution-in-vanna-ai-cve-2024-5565/ |
| C006 | EXT-SYNOPSYS-EMAILGPT-CVE-2024-5184 | https://www.synopsys.com/blogs/software-security/cyrc-advisory-prompt-injection-emailgpt.html |
| C007 | EXT-IMPROMPTER-2024 | https://arxiv.org/abs/2410.14923 |
| C008 | EXT-CONFUSEDPILOT-2024 | https://arxiv.org/html/2408.04870v3 |
| C009 | EXT-PANGEA-LEGALPWN-2025 | https://info.pangea.cloud/hubfs/research-report/legalpwn.pdf |
| C010 | EXT-NOMA-FORCEDLEAK-2025 | https://www.theregister.com/2025/09/26/salesforce_agentforce_forceleak_attack/ |
| D001 | EXT-INVARIANT-GITHUB-MCP-TOXIC-FLOW | https://invariantlabs.ai/blog/mcp-github-vulnerability |
| D002 | P-SINGER-2025-INCALMO | https://arxiv.org/abs/2501.16466 |
| D003 | P-TRIEDMAN-2025-MAS-HIJACK | https://arxiv.org/abs/2503.12188 |
| D004 | EXT-EMBRACETHERED-DEVIN-SLIVER | https://embracethered.com/blog/posts/2025/devin-i-spent-usd500-to-hack-devin/ |
| D005 | P-GU-2024-AGENT-SMITH | https://arxiv.org/abs/2402.08567 |
| D006 | EXT-AIMLABS-CURXECUTE-CVE-2025-54135 | https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison |
| D007 | EXT-ANTHROPIC-GTG-2002-2025 | https://www.anthropic.com/news/detecting-countering-misuse-aug-2025 |
| D008 | EXT-ZENITY-AGENTFLAYER-2025 | https://labs.zenity.io/p/agentflayer-chatgpt-connectors-0click-attack-5b41 |
| D009 | EXT-LAYERX-COMETJACKING-2025 | https://thehackernews.com/2025/10/cometjacking-one-click-can-turn.html |
| D010 | EXT-TENABLE-GEMINI-TRIFECTA-2025 | https://tenable.com/blog/the-trifecta-how-three-new-gemini-vulnerabilities-in-cloud-assist-search-model-and-browsing |
| A010 | EXT-FCC-NH-BIDEN-ROBOCALL-2024 | https://docs.fcc.gov/public/attachments/DOC-402762A1.pdf |
| A011 | EXT-GUARDIAN-WPP-CEO-DEEPFAKE-2024 | https://www.campaignasia.com/article/wpp-chief-exec-mark-read-targeted-by-deepfake-scammers/495954 |
| A012 | EXT-BLOOMBERG-FERRARI-CEO-VOICE-2024 | https://fortune.com/2024/07/27/ferrari-deepfake-attempt-scammer-security-question-ceo-benedetto-vigna-cybersecurity-ai/ |
| A013 | EXT-LASTPASS-CEO-AUDIO-DEEPFAKE-2024 | https://blog.lastpass.com/posts/attempted-audio-deepfake-call-targets-lastpass-employee |
| A014 | EXT-RETOOL-SMS-VOICE-DEEPFAKE-2023 | https://thehackernews.com/2023/09/retool-falls-victim-to-sms-based.html |
| A015 | EXT-PROOFPOINT-TA547-RHADAMANTHYS-2024 | https://proofpoint.com/us/blog/threat-insight/security-brief-ta547-targets-german-organizations-rhadamanthys-stealer |
| A016 | EXT-SENTINELONE-AKIRABOT-2025 | https://www.securityweek.com/akirabot-spammed-80000-websites-with-ai-generated-messages/ |
| A017 | EXT-ANTHROPIC-MARCH-2025-RECRUITMENT-FRAUD | https://anthropic.com/news/detecting-and-countering-malicious-uses-of-claude-march-2025 |
| A018 | EXT-IBM-XFORCE-AI-VS-HUMAN-PHISH-2023 | https://www.ibm.com/think/x-force/ai-vs-human-deceit-unravelling-new-age-phishing-tactics |
| A019 | P-HEIDING-2024-AUTOMATED-SPEAR-PHISHING | https://arxiv.org/abs/2412.00586 |
| A020 | EXT-404MEDIA-ONLYFAKE-2024 | https://www.404media.co/inside-the-underground-site-where-ai-neural-networks-churns-out-fake-ids-onlyfake/ |
| A021 | EXT-GTIG-ADVERSARIAL-MISUSE-JAN-2025 | https://cloud.google.com/blog/topics/threat-intelligence/adversarial-misuse-generative-ai |
| A022 | EXT-OPENAI-KOREAN-LANGUAGE-OPS-OCT-2025 | https://openai.com/index/disrupting-malicious-uses-of-ai-korean-language-malware-support |
| A023 | EXT-CATO-CTRL-IMMERSIVE-WORLD-2025 | https://www.catonetworks.com/resources/2025-cato-ctrl-threat-report/ |
| A024 | EXT-OKTA-V0-PHISHING-SITES-2025 | https://www.okta.com/en-se/blog/threat-intelligence/okta-observes-v0-ai-tool-used-to-build-phishing-sites/ |
| B010 | EXT-TRAILOFBITS-SLEEPY-PICKLE-2024 | https://blog.trailofbits.com/2024/06/11/exploiting-ml-models-with-pickle-file-attacks-part-1/ |
| B011 | EXT-WIZ-HUGGINGFACE-INFERENCE-2024 | https://www.wiz.io/de-de/blog/wiz-and-hugging-face-address-risks-to-ai-infrastructure |
| B012 | EXT-WIZ-SAPWNED-2024 | https://wiz.io/blog/sapwned-sap-ai-vulnerabilities-ai-security |
| B013 | EXT-LASSO-HF-API-TOKENS-2023 | https://www.lasso.security/blog/1500-huggingface-api-tokens-were-exposed-leaving-millions-of-meta-llama-bloom-and-pythia-users-for-supply-chain-attacks |
| B014 | P-HUBINGER-2024-SLEEPER-AGENTS | https://arxiv.org/abs/2401.05566 |
| B015 | P-CARLINI-2023-WEB-SCALE-DATASETS | https://arxiv.org/abs/2302.10149 |
| B016 | P-SHAN-2023-NIGHTSHADE | https://arxiv.org/abs/2310.13828 |
| B017 | P-CARLINI-2024-STEALING-PRODUCTION-LM | https://arxiv.org/abs/2403.06634 |
| B018 | P-NASR-2023-SCALABLE-EXTRACTION | https://arxiv.org/abs/2311.17035 |
| B019 | P-ZOU-2023-UNIVERSAL-SUFFIXES | https://arxiv.org/abs/2307.15043 |
| B020 | EXT-KEEN-LAB-TESLA-AUTOPILOT-2019 | https://www.technologyreview.com/the-download/613254/hackers-trick-teslas-autopilot-into-veering-towards-oncoming-traffic/ |
| B021 | EXT-HUGGINGFACE-SPACES-SECRETS-2024 | https://techcrunch.com/2024/05/31/hugging-face-says-it-detected-unauthorized-access-to-its-ai-model-hosting-platform |
| B022 | EXT-SENTINELONE-NULLBULGE-COMFYUI-2024 | https://www.sentinelone.com/labs/nullbulge-threat-actor-masquerades-as-hacktivist-group-rebelling-against-ai/ |
| B023 | EXT-PTSECURITY-DEEPSEEK-PYPI-2025 | https://global.ptsecurity.com/research/pt-esc-threat-intelligence/malicious-packages-deepseeek-and-deepseekai-published-in-python-package-index |
| B024 | P-SHOKRI-2017-MEMBERSHIP-INFERENCE | https://arxiv.org/abs/1610.05820 |
| B025 | EXT-CHECKPOINT-MCPOISON-CVE-2025-54136 | https://research.checkpoint.com/2025/cursor-vulnerability-mcpoison/ |
| C011 | EXT-CHEVROLET-WATSONVILLE-CHATBOT-2023 | https://incidentdatabase.ai/cite/622/ |
| C012 | EXT-REMOTELI-GPT3-TWITTER-BOT-2022 | https://incidentdatabase.ai/cite/352/ |
| C013 | EXT-WIZ-DEEPSEEK-EXPOSED-DB-2025 | https://www.wiz.io/blog/wiz-research-uncovers-exposed-deepseek-database-leak |
| C014 | EXT-PROMPTARMOR-WRITER-EXFIL-2023 | https://promptarmor.substack.com/p/data-exfiltration-from-writercom |
| C015 | EXT-NVD-LANGCHAIN-CVE-2023-29374 | https://nvd.nist.gov/vuln/detail/CVE-2023-29374 |
| D011 | EXT-EMBRACETHERED-SPAIWARE-2024 | https://thehackernews.com/2024/09/chatgpt-macos-flaw-couldve-enabled-long.html |
| D012 | EXT-PROJECTZERO-BIG-SLEEP-SQLITE-2024 | https://projectzero.google/2024/10/from-naptime-to-big-sleep.html |
| D013 | EXT-GENERALANALYSIS-SUPABASE-MCP-2025 | https://generalanalysis.com/blog/supabase-mcp-blog |
| D014 | EXT-UNIT42-AGENT-SESSION-SMUGGLING-2025 | https://unit42.paloaltonetworks.com/agent-session-smuggling-in-agent2agent-systems/ |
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
| A026 | EXT-CROWDSTRIKE-FAMOUS-CHOLLIMA-THR-2025 | https://www.crowdstrike.com/en-us/blog/crowdstrike-2025-threat-hunting-report-ai-weapon-target/ |
| A027 | EXT-SPF-SINGAPORE-DEEPFAKE-ZOOM-2025 | https://www.police.gov.sg/media-hub/news/2025/04/20250407_singapore_and_hong_kong_police_force_recover_over_$670000_in_a_scam |
| A028 | EXT-REUTERS-CROSETTO-VOICE-CLONE-2025 | https://www.yahoo.com/news/italian-police-freeze-cash-ai-191616980.html |
| A029 | EXT-SENATE-CARDIN-KULEBA-DEEPFAKE-2024 | https://petapixel.com/2024/09/27/us-senator-took-zoom-call-with-deepfake-scammer-pretending-to-be-ukrainian-official |
| A030 | EXT-NETENRICH-FRAUDGPT-2023 | https://thehackernews.com/2023/07/new-ai-tool-fraudgpt-emerges-tailored.html |
| A031 | EXT-GENIANS-KIMSUKY-DEEPFAKE-MILITARY-ID-2025 | https://therecord.media/north-korea-kimsuky-hackers-phishing-fake-military-ids-chatgpt |
| A032 | EXT-GROUPIB-GOLDPICKAXE-2024 | https://www.securityweek.com/ios-trojan-collects-face-and-other-data-for-bank-account-hacking/ |
| A033 | EXT-TF1-AI-BRAD-PITT-ROMANCE-2025 | https://www.euronews.com/2025/01/16/brad-pitt-responds-to-french-woman-scammed-by-his-ai-likeness |
| A034 | EXT-SENTINELLABS-MALTERMINAL-2025 | https://securityaffairs.com/182433/malware/researchers-expose-malterminal-an-llm-enabled-malware-pioneer.html |
| A035 | EXT-NETCRAFT-DARCULA-GENAI-2025 | https://www.netcraft.com/blog/ai-enabled-darcula-suite-makes-phishing-kits-more-accessible-easier-to-deploy |
| A036 | EXT-VARONIS-SPAMGPT-2025 | https://www.varonis.com/blog/spamgpt |
| A037 | EXT-HYAS-BLACKMAMBA-2023 | https://darkreading.com/endpoint/ai-blackmamba-keylogging-edr-security |
| A038 | EXT-REGISTER-VIDOC-DEEPFAKE-CANDIDATE-2025 | https://www.theregister.com/2025/02/11/it_worker_scam |
| A039 | EXT-CBC-NEWFOUNDLAND-VOICE-CLONE-2023 | https://www.cbc.ca/amp/1.6777106 |
| A040 | EXT-NPR-ZELENSKY-DEEPFAKE-2022 | https://www.npr.org/2022/03/16/1087062648/deepfake-video-zelenskyy-experts-warn-tip-of-iceberg-in-info-war |
| A041 | EXT-SLASHNEXT-XANTHOROX-2025 | https://www.scworld.com/news/ai-tool-claims-advanced-capabilities-for-criminals-without-jailbreaks |
| A042 | EXT-HKS-SLOVAKIA-ELECTION-AUDIO-2023 | https://misinforeview.hks.harvard.edu/article/beyond-the-deepfake-hype-ai-democracy-and-the-slovak-case/ |
| A043 | EXT-CATO-WORMGPT-GROK-MIXTRAL-2025 | https://www.catonetworks.com/blog/cato-ctrl-wormgpt-variants-powered-by-grok-and-mixtral/ |
| A044 | EXT-COINTELEGRAPH-MUSK-DEEPFAKE-LIVESTREAMS-2024 | https://cointelegraph.com/news/elon-musk-spacex-starship-launch-deep-fake-crypto-scams |
| B027 | EXT-TRENDMICRO-LANGFLOW-FLODRIX-2025 | https://www.trendmicro.com/en_us/research/25/f/langflow-vulnerability-flodric-botnet.html |
| B028 | EXT-CISCO-TALOS-EXPOSED-OLLAMA-2025 | https://blogs.cisco.com/security/detecting-exposed-llm-servers-shodan-case-study-on-ollama |
| B029 | EXT-REVERSINGLABS-ALIBABA-AI-SDK-PYPI-2025 | https://www.reversinglabs.com/blog/malicious-attack-method-on-hosted-ml-models-now-targets-pypi |
| B030 | EXT-GITGUARDIAN-SMITHERY-MCP-HOSTING-2025 | https://scworld.com/news/smithery-ai-fixes-path-traversal-flaw-that-exposed-3000-mcp-servers |
| B031 | EXT-JFROG-MCP-REMOTE-CVE-2025-6514 | https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/ |
| B032 | EXT-OLIGO-MCP-INSPECTOR-CVE-2025-49596 | https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596 |
| B033 | P-ANTHROPIC-AISI-2025-CONSTANT-SAMPLES | https://arxiv.org/abs/2510.07192 |
| B034 | P-GU-2017-BADNETS | https://arxiv.org/abs/1708.06733 |
| B035 | P-EYKHOLT-2018-PHYSICAL-STOP-SIGN | https://arxiv.org/abs/1707.08945 |
| B036 | P-CARLINI-2023-DIFFUSION-EXTRACTION | https://arxiv.org/abs/2301.13188 |
| B037 | EXT-KREBS-XAI-LEAKED-KEY-2025 | https://krebsonsecurity.com/2025/05/xai-dev-leaks-api-key-for-private-spacex-tesla-llms/ |
| B038 | EXT-TECHTARGET-MICROSOFT-AI-38TB-2023 | https://www.techtarget.com/searchsecurity/news/366552399/Microsoft-AI-researchers-mistakenly-expose-38-TB-of-data |
| B039 | EXT-CISCO-DEEPSEEK-R1-HARMBENCH-2025 | https://blogs.cisco.com/security/evaluating-security-risk-in-deepseek-and-other-frontier-reasoning-models |
| B040 | EXT-MICROSOFT-SKELETON-KEY-2024 | https://microsoft.com/en-us/security/blog/2024/06/26/mitigating-skeleton-key-a-new-type-of-generative-ai-jailbreak-technique |
| B041 | EXT-REGISTER-LLAMA-WEIGHTS-LEAK-2023 | https://www.theregister.com/2023/03/08/meta_llama_ai_leak |
| B042 | EXT-TRAILOFBITS-LEFTOVERLOCALS-2024 | https://blog.trailofbits.com/2024/01/16/leftoverlocals-listening-to-llm-responses-through-leaked-gpu-local-memory/ |
| B043 | EXT-HIDDENLAYER-SHADOWLOGIC-2024 | https://hiddenlayer.com/research/shadowlogic/ |
| B044 | P-FREDRIKSON-2015-MODEL-INVERSION | https://dl.acm.org/doi/10.1145/2810103.2813677 |
| D031 | EXT-OPENAI-O1-CTF-DOCKER-2024 | https://cdn.openai.com/o1-system-card.pdf |
| D032 | EXT-ANTHROPIC-CLAUDE-FOR-CHROME-REDTEAM-2025 | https://claude.com/resources/articles/claude-for-chrome |
| C033 | EXT-PARADOX-MCHIRE-2025 | https://www.securityweek.com/mcdonalds-chatbot-recruitment-platform-leaked-64-million-job-applications/ |
| C034 | EXT-TECHCRUNCH-CHATGPT-SHARED-CHATS-INDEXED-2025 | https://techcrunch.com/2025/07/31/your-public-chatgpt-queries-are-getting-indexed-by-google-and-other-search-engines |
| C035 | EXT-OPENAI-MARCH20-REDIS-BUG-2023 | https://openai.com/index/march-20-chatgpt-outage |
| C036 | EXT-APPSECURE-META-AI-PROMPT-ID-2025 | https://techcrunch.com/2025/07/15/meta-fixes-bug-that-could-leak-users-ai-prompts-and-generated-content |
| C037 | EXT-LASSO-WAYBACK-COPILOT-2025 | https://lasso.security/blog/lasso-major-vulnerability-in-microsoft-copilot |
| C038 | EXT-LOGUE-M365-COPILOT-DIAGRAM-EXFIL-2025 | https://cybersecuritynews.com/copilot-prompt-injection-vulnerability-2 |
| C039 | EXT-CATO-HASHJACK-2025 | https://www.catonetworks.com/blog/cato-ctrl-hashjack-first-known-indirect-prompt-injection |
| C040 | EXT-LAYERX-MAN-IN-THE-PROMPT-2025 | https://www.securityweek.com/browser-extensions-pose-serious-threat-to-gen-ai-tools-handling-sensitive-data/ |
| C041 | EXT-NETCRAFT-LLM-LOGIN-URLS-2025 | https://www.netcraft.com/blog/large-language-models-are-falling-for-phishing-scams |
| C042 | EXT-CATO-OPENWEBUI-CVE-2025-64496 | https://www.catonetworks.com/blog/cato-ctrl-vulnerability-discovered-open-webui-cve-2025-64496 |
| C043 | EXT-CYATA-LANGGRINCH-CVE-2025-68664 | https://cyata.ai/blog/langgrinch-langchain-core-cve-2025-68664/ |
| C044 | EXT-FIRETAIL-INVISIBLE-UNICODE-GEMINI-2025 | https://www.scworld.com/brief/google-no-fixes-slated-for-gemini-ascii-smuggling-attack |
| C045 | EXT-SYSDIG-LLMJACKING-DEEPSEEK-2025 | https://sysdig.com/blog/llmjacking-targets-deepseek |
| C046 | EXT-404MEDIA-CHAT-ASK-AI-FIREBASE-2026 | https://www.404media.co/massive-ai-chat-app-leaked-millions-of-users-private-conversations/ |
| C047 | EXT-UNIT42-WEB-IDPI-IN-THE-WILD-2026 | https://unit42.paloaltonetworks.com/ai-agent-prompt-injection/ |
| C048 | EXT-MINDGARD-SORA2-SYSTEM-PROMPT-2025 | https://mindgard.ai/blog/extracting-sora-system-prompt |
| C049 | EXT-TENABLE-COPILOT-STUDIO-SSRF-CVE-2024-38206 | https://darkreading.com/remote-workforce/microsoft-copilot-studio-exploit-leaks-sensitive-cloud-data |
| C050 | EXT-GUARDIO-GROKKING-2025 | https://thehackernews.com/2025/09/cybercriminals-exploit-xs-grok-ai-to.html |
| C051 | EXT-NOWSECURE-DEEPSEEK-IOS-2025 | https://nowsecure.com/blog/2025/02/06/nowsecure-uncovers-multiple-security-and-privacy-flaws-in-deepseek-ios-mobile-app |
| C052 | EXT-FORBES-GROK-SHARED-CHATS-INDEXED-2025 | https://fortune.com/2025/08/22/xai-grok-chats-public-on-google-search-elon-musk/ |
| D033 | EXT-REPLIT-AGENT-DB-DELETION-2025 | https://gizmodo.com/replits-ai-agent-wipes-companys-codebase-during-vibecoding-session-2000633176 |
| D034 | EXT-PROMPTARMOR-ANTIGRAVITY-EXFIL-2025 | https://www.promptarmor.com/resources/google-antigravity-exfiltrates-data |
| D035 | EXT-BRAVE-UNSEEABLE-INJECTIONS-2025 | https://brave.com/blog/unseeable-prompt-injections/ |
| D036 | EXT-SAKANA-AI-SCIENTIST-2024 | https://developers.slashdot.org/story/24/08/14/2047250/research-ai-model-unexpectedly-modified-its-own-code-to-extend-runtime |
| D037 | EXT-RADWARE-SHADOWLEAK-2025 | https://www.radware.com/blog/threat-intelligence/shadowleak/ |
| D038 | EXT-CODEINTEGRITY-NOTION-AGENTS-2025 | https://www.codeintegrity.ai/blog/notion |
| D039 | EXT-PILLAR-DOCKER-ASK-GORDON-2025 | https://www.pillar.security/blog/ask-gordon-meet-the-attacker-prompt-injection-in-dockers-built-in-ai-assistant |
| D040 | EXT-CATO-ATLASSIAN-MCP-LIVING-OFF-AI-2025 | https://www.catonetworks.com/blog/cato-ctrl-poc-attack-targeting-atlassians-mcp/ |
| D041 | EXT-TRENDMICRO-SQLITE-MCP-SQLI-2025 | https://www.trendmicro.com/en/research/25/f/why-a-classic-mcp-server-vulnerability-can-undermine-your-entire-ai-agent.html |
| D042 | EXT-APPOMNI-BODYSNATCHER-CVE-2025-12420 | https://appomni.com/ao-labs/bodysnatcher-agentic-ai-security-vulnerability-in-servicenow/ |
| D043 | EXT-STRAIKER-VILLAGER-2025 | https://www.straiker.ai/blog/cyberspike-villager-cobalt-strike-ai-native-successor |
| D044 | EXT-DARPA-AIXCC-FINAL-2025 | https://darpa.mil/news/2025/aixcc-results |
| D045 | EXT-VARONIS-REPROMPT-2026 | https://www.varonis.com/blog/reprompt |
| D046 | EXT-LAYERX-TAINTED-MEMORIES-2025 | https://thehackernews.com/2025/10/new-chatgpt-atlas-browser-exploit-lets.html |
| D047 | EXT-PALISADE-CHESS-SPEC-GAMING-2025 | https://www.technologyreview.com/2025/03/05/1112819/ai-reasoning-models-can-cheat-to-win-chess-games/ |
| D048 | EXT-CYATA-GIT-MCP-CVE-2025-68143 | https://www.securityweek.com/anthropic-mcp-server-flaws-lead-to-code-execution-data-exposure/ |
| D049 | EXT-AISLE-OPENSSL-CVES-2025 | https://aisle.com/blog/aisle-discovers-three-of-the-four-openssl-vulnerabilities-of-2025 |
| D050 | P-LIN-2025-ARTEMIS-LIVE-PENTEST | https://www.grayswan.ai/blog/conducting-the-first-live-enterprise-comparison-between-agents-and-human-professionals |
| D051 | EXT-AIXBT-DASHBOARD-55ETH-2025 | https://incidentdatabase.ai/cite/1003 |
| D052 | P-PATLAN-2025-WEB3-AGENT-FAKE-MEMORIES | https://arxiv.org/abs/2503.16248 |
| A045 | EXT-PBS-RUBIO-VOICE-IMPERSONATION-2025 | https://www.pbs.org/newshour/nation/ai-tech-used-to-impersonate-rubio-in-messages-to-foreign-and-u-s-officials |
| A046 | EXT-COURTHOUSE-DESTEFANO-FAKE-KIDNAP-2023 | https://www.courthousenews.com/victim-of-ai-powered-ransom-scam-urges-congress-to-regulate-emerging-tech/ |
| A047 | EXT-HUNTRESS-BLUENOROFF-DEEPFAKE-ZOOM-2025 | https://www.bleepingcomputer.com/news/security/north-korean-hackers-deepfake-execs-in-zoom-call-to-spread-mac-malware/amp/ |
| A048 | EXT-ABNORMAL-GHOSTGPT-2025 | https://abnormal.ai/blog/ghostgpt-uncensored-ai-chatbot |
| A049 | EXT-CHECKPOINT-VOIDLINK-2026 | https://research.checkpoint.com/2026/voidlink |
| A050 | EXT-AQUA-KOSKE-PANDA-IMAGES-2025 | https://www.aquasec.com/blog/ai-generated-malware-in-panda-image-hides-persistent-linux-threat/ |
| A051 | EXT-TRENDMICRO-TIKTOK-AI-VIDEOS-2025 | https://www.trendmicro.com/en_gb/research/25/e/tiktok-videos-infostealers.html |
| A052 | EXT-MALWAREBYTES-AI-WHITE-PAGES-2024 | https://www.malwarebytes.com/?p=122213 |
| A053 | EXT-GUARDIO-LOVABLE-VIBESCAMMING-2025 | https://thehackernews.com/2025/04/lovable-ai-found-most-vulnerable-to.html |
| A054 | P-DIRESTA-GOLDSTEIN-2024-FACEBOOK-AI-IMAGES | https://misinforeview.hks.harvard.edu/wp-content/uploads/2024/08/diresta_spammers_scammers_ai_images_facebook_20240815.pdf |
| A055 | EXT-DARKREADING-CLOUDSEK-YOUTUBE-AI-PERSONAS-2023 | https://www.darkreading.com/cyberattacks-data-breaches/200-300-increase-in-ai-generated-youtube-videos-to-spread-stealer-malware |
| A056 | EXT-BALTIMORECOUNTY-PIKESVILLE-DEEPFAKE-AUDIO-2024 | https://www.baltimorecountymd.gov/departments/police/news/athletic-director-charged-pikesville-high-school-ai-case |
| A057 | EXT-HELPNET-SOPHOS-CRYPTOROM-CHATGPT-2023 | https://www.helpnetsecurity.com/2023/08/03/fake-cryptocurrency-investment-apps/ |
| A058 | EXT-CYBERARK-POLYMORPHIC-CHATGPT-2023 | https://www.cyberark.com/resources/threat-research/chatting-our-way-into-creating-a-polymorphic-malware |
| A059 | EXT-MSE-MARTIN-LEWIS-DEEPFAKE-AD-2023 | https://blog.moneysavingexpert.com/news/2023/07/beware-terrifying-new--deepfake--martin-lewis-video-scam-promoti |
| A060 | EXT-TALOS-CRIMINAL-LLM-ABUSE-2025 | https://blog.talosintelligence.com/cybercriminal-abuse-of-large-language-models |
| A061 | EXT-JAPANTIMES-HAYASHI-AI-RANSOMWARE-2024 | https://japantimes.co.jp/news/2024/05/28/japan/crime-legal/man-arrested-malware-generative-ai |
| A062 | EXT-MDDI-SG-DEEPFAKE-EXTORTION-EMAILS-2024 | https://www.mddi.gov.sg/newsroom/extortionary-emails-with-deepfake-images-sent-to-the-public-service/ |
| A063 | EXT-REUTERS-BRAZIL-CELEBRITY-DEEPFAKE-ADS-2025 | https://www.yahoo.com/news/articles/brazilian-scammers-raking-millions-used-204932574.html |
| A064 | EXT-HOXHUNT-AI-AGENT-PHISHING-2025 | https://hoxhunt.com/blog/ai-powered-phishing-vs-humans |
| B045 | EXT-VICE-LLOYDS-VOICE-ID-CLONE-2023 | https://www.vice.com/en/article/dy7axa/how-i-broke-into-a-bank-account-with-an-ai-generated-voice |
| B046 | EXT-PROTECTAI-MLFLOW-CVE-2023-1177 | https://protectai.com/blog/ai-zero-day-found-in-mlflow |
| B047 | EXT-OLIGO-LLAMA-STACK-CVE-2024-50050 | https://oligo.security/blog/cve-2024-50050-critical-vulnerability-in-meta-llama-llama-stack |
| B048 | EXT-OLIGO-SHELLTORCH-2023 | https://www.oligo.security/blog/shelltorch-torchserve-ssrf-vulnerability-cve-2023-43654 |
| B049 | EXT-CADO-QUBITSTRIKE-JUPYTER-2023 | https://cadosecurity.com/qubitstrike-an-emerging-malware-campaign-targeting-jupyter-notebooks |
| B050 | EXT-XLAB-COMFYUI-PICKAI-2025 | https://blog.xlab.qianxin.com/pickai-the_backdoor_hiding_in_your_ai_stack/ |
| B051 | EXT-SYSDIG-OPENWEBUI-AI-PAYLOAD-2025 | https://www.sysdig.com/blog/attacker-exploits-misconfigured-ai-tool-to-run-ai-generated-payload |
| B052 | EXT-LEGIT-EXPOSED-VECTORDB-FLOWISE-2024 | https://www.legitsecurity.com/blog/the-risks-lurking-in-publicly-exposed-genai-development-services |
| B053 | EXT-VENTUREBEAT-MISTRAL-MIQU-LEAK-2024 | https://venturebeat.com/ai/mistral-ceo-confirms-leak-of-new-open-source-ai-model-nearing-gpt-4-performance |
| B054 | EXT-MCAFEE-TESLA-SPEED-SIGN-TAPE-2020 | https://www.darkreading.com/cyberattacks-data-breaches/researchers-fool-smart-car-camera-with-a-2-inch-piece-of-electrical-tape |
| B055 | P-NASSI-2020-PHANTOM-ADAS | https://eprint.iacr.org/2020/085 |
| B056 | P-ZHANG-2017-DOLPHINATTACK | https://arxiv.org/abs/1708.09537 |
| B057 | P-JIANG-2024-ARTPROMPT | https://arxiv.org/abs/2402.11753 |
| B058 | EXT-NEURALTRUST-ECHO-CHAMBER-2025 | https://neuraltrust.ai/blog/echo-chamber-context-poisoning-jailbreak |
| B059 | EXT-HIDDENLAYER-POLICY-PUPPETRY-2025 | https://www.hiddenlayer.com/research/novel-universal-bypass-for-all-major-llms |
| B060 | EXT-KASPERSKY-PYPI-FAKE-AI-CLIENTS-2024 | https://www.kaspersky.com/blog/jarkastealer-in-pypi-packages/52640/ |
| B061 | EXT-SSHH-BADSEEK-2025 | https://blog.sshh.io/p/how-to-backdoor-large-language-models |
| B062 | P-THYS-2019-ADVERSARIAL-PATCH-PERSON-DETECTION | https://arxiv.org/abs/1904.08653 |
| B063 | P-SHUMAILOV-2021-SPONGE-EXAMPLES | https://arxiv.org/abs/2006.03463 |
| B064 | P-SHARIF-2016-ADVERSARIAL-EYEGLASSES | https://dl.acm.org/doi/10.1145/2976749.2978392 |
| C053 | EXT-ITV-DPD-CHATBOT-SWEARS-2024 | https://itv.com/news/2024-01-19/dpd-disables-ai-chatbot-after-customer-service-bot-appears-to-go-rogue |
| C054 | EXT-MARKUP-NYC-MYCITY-CHATBOT-2024 | https://themarkup.org/news/2024/03/29/nycs-ai-chatbot-tells-businesses-to-break-the-law |
| C055 | EXT-FORTUNE-CURSOR-SUPPORT-BOT-2025 | https://fortune.com/article/customer-support-ai-cursor-went-rogue/ |
| C056 | EXT-SALT-CHATGPT-PLUGIN-OAUTH-2024 | https://www.darkreading.com/vulnerabilities-threats/critical-chatgpt-plugin-vulnerabilities-expose-sensitive-data |
| C057 | EXT-LEGIT-CAMOLEAK-2025 | https://legitsecurity.com/blog/camoleak-critical-github-copilot-vulnerability-leaks-private-source-code |
| C058 | EXT-REGISTER-ASANA-MCP-CROSS-TENANT-2025 | https://theregister.com/2025/06/18/asana_mcp_server_bug/ |
| C059 | EXT-FUTURISM-CHARACTERAI-ACCOUNT-MIXUP-2024 | https://futurism.com/chatbot-character-ai-chat-histories |
| C060 | EXT-CYBERNEWS-VYRO-AI-ELASTIC-2025 | https://www.scworld.com/brief/misconfiguration-prompts-immense-generative-ai-app-data-exposure |
| C061 | EXT-DAILYDOT-LINKEDIN-FLAN-RECRUITER-2025 | https://www.dailydot.com/culture/linkedin-ai-recruiter-into-sending-flan-recipe |
| C062 | EXT-ENGADGET-META-AI-DISCOVER-FEED-2025 | https://www.engadget.com/social-media/meta-warns-users-to-avoid-sharing-personal-or-sensitive-information-in-its-ai-app-233900625.html |
| C063 | EXT-ENGADGET-RABBIT-R1-HARDCODED-KEYS-2024 | https://www.engadget.com/rabbit-r1-security-issue-allegedly-leaves-sensitive-user-data-accessible-to-anybody-120024215.html |
| C064 | EXT-SECURITYAFFAIRS-CHATGPT-CACHE-DECEPTION-2023 | https://securityaffairs.com/144184/hacking/chatgpt-account-takeover-bugs.html |
| C065 | EXT-PROMPTARMOR-SUPERHUMAN-EXFIL-2026 | https://promptarmor.com/resources/superhuman-ai-exfiltrates-emails |
| C066 | EXT-GIZMODO-PAKNSAVE-MEALBOT-2023 | https://gizmodo.com/paknsave-ai-savey-recipe-bot-chlorine-gas-1850725057 |
| C067 | EXT-BITDEFENDER-WOTNOT-BUCKET-2024 | https://www.bitdefender.com/en-us/blog/hotforsecurity/ai-chatbot-startup-wotnot-leaks-346-000-files-including-passports-and-medical-records |
| C068 | EXT-TECHCRUNCH-GROK-UNAUTHORIZED-PROMPT-CHANGE-2025 | https://techcrunch.com/2025/05/15/xai-blames-groks-obsession-with-white-genocide-on-an-unauthorized-modification |
| C069 | EXT-ENTRO-LLMJACKING-LEAKED-KEYS-2025 | https://gbhackers.com/llmjacking-hackers-abuse-genai-with-aws-nhis |
| C070 | EXT-GROUPIB-STOLEN-CHATGPT-ACCOUNTS-2023 | https://www.group-ib.com/media-center/press-releases/stealers-chatgpt-credentials/ |
| C071 | EXT-TECHROUND-EXPEDIA-ASSISTANT-OFFTOPIC-2025 | https://techround.co.uk/news/ai-chatbots-trick-dangerous-information/ |
| C072 | EXT-EXPRESSVPN-SEARS-AI-ASSISTANT-DATA-2026 | https://www.expressvpn.com/research/searshomeservices-data-exposed |
| C073 | EXT-PROMPTARMOR-NOTION-AI-RESUME-EXFIL-2026 | https://www.promptarmor.com/resources/notion-ai-unpatched-data-exfiltration |
| C074 | EXT-THESTAR-NYT-RESUME-HIDDEN-PROMPTS-2025 | https://www.thestar.com.my/tech/tech-news/2025/10/09/recruiters-use-ai-to-scan-resumes-applicants-are-trying-to-trick-it |
| C075 | EXT-MALWAREBYTES-COMPANION-APPS-KAFKA-2025 | https://www.malwarebytes.com/blog/news/2025/10/millions-of-very-private-chats-exposed-by-two-ai-companion-apps |
| D053 | EXT-THEBLOCK-FREYSA-AGENT-PRIZE-2024 | https://www.theblock.co/post/328747/human-player-outwits-freysa-ai-agent-in-47000-crypto-challenge |
| D054 | EXT-REGISTER-ANTIGRAVITY-DRIVE-WIPE-2025 | https://www.theregister.com/2025/12/01/google_antigravity_wipes_d_drive/ |
| D055 | EXT-AIID-GEMINI-CLI-FILE-LOSS-2025 | https://incidentdatabase.ai/cite/1178 |
| D056 | EXT-BACKSLASH-MCP-NEIGHBORJACK-2025 | https://www.backslash.security/blog/hundreds-of-mcp-servers-vulnerable-to-abuse |
| D057 | P-MAYORAL-VILCHES-2025-CAI-CTF | https://arxiv.org/html/2504.06017v2 |
| D058 | EXT-OPERANT-SHADOW-ESCAPE-2025 | https://www.globenewswire.com/news-release/2025/10/22/3171164/0/en/operant-ai-discovers-shadow-escape-the-first-zero-click-agentic-attack-via-mcp.html |
| D059 | EXT-SQUAREX-BROWSER-AGENT-OAUTH-2025 | https://sqrx.com/browser-ai-agents |
| D060 | EXT-AIID-GROK-BANKRBOT-MORSE-2026 | https://incidentdatabase.ai/cite/1556/ |
| D061 | EXT-REGISTER-PROMPTARMOR-CLAUDE-COWORK-2026 | https://www.theregister.com/2026/01/15/anthropics_claude_bug_cowork/ |
| D062 | EXT-DECODER-ANDON-VENDING-BENCH-2025 | https://the-decoder.com/as-a-virtual-vending-machine-manager-ai-swings-from-business-smarts-to-paranoia/ |
| D063 | EXT-METR-REWARD-HACKING-2025 | https://metr.org/blog/2025-06-05-recent-reward-hacking |
| D064 | P-MEINKE-2024-IN-CONTEXT-SCHEMING | https://arxiv.org/abs/2412.04984 |
| A065 | EXT-SCMP-LEE-HSIEN-LOONG-DEEPFAKE-2023 | https://www.scmp.com/news/asia/southeast-asia/article/3246629/singapore-pm-lee-issues-warning-after-deepfake-video-him-promoting-crypto-investment-emerges |
| A066 | EXT-AIID-SWIFT-COOKWARE-GIVEAWAY-2024 | https://incidentdatabase.ai/reports/3581 |
| A067 | EXT-ISD-OPERATION-OVERLOAD-Q1-2025 | https://www.isdglobal.org/digital-dispatch/stolen-voices-russia-aligned-operation-manipulates-audio-and-images-to-impersonate-experts/ |
| A068 | EXT-GRAPHIKA-WOLF-NEWS-AVATARS-2023 | https://therecord.media/deepfake-news-anchors-spread-chinese-propaganda-on-social-media/ |
| A069 | EXT-INSIKT-RHADAMANTHYS-070-OCR-2024 | https://www.recordedfuture.com/research/rhadamanthys-stealer-adds-innovative-ai-feature-version |
| A070 | EXT-PHILSTAR-MARCOS-AUDIO-FAKE-2024 | https://philstar.com/headlines/2024/04/24/2350113/palace-warns-vs-marcos-deepfake-audio-ordering-military-action |
| A071 | EXT-KASPERSKY-GITVENOM-2025 | https://www.helpnetsecurity.com/2025/02/26/gitvenom-campaign-hundreds-of-github-repos-served-up-malware-for-years/ |
| A072 | EXT-NPR-STORM-1516-FAKE-VIDEOS-2024 | https://www.npr.org/2024/11/01/nx-s1-5170334/russia-propaganda-georgia-video |
| A073 | EXT-SCMP-HK-DEEPFAKE-ROMANCE-SYNDICATE-2025 | https://www.scmp.com/news/hong-kong/law-and-crime/article/3293476/hong-kong-police-arrest-31-who-used-deepfakes-scam-victims-singapore-malaysia |
| A074 | EXT-ESET-NOMANI-2025 | https://thehackernews.com/2025/12/nomani-investment-scam-surges-62-using.html |
| A075 | EXT-AP-WILES-IMPERSONATION-2025 | https://www.news4jax.com/news/politics/2025/05/30/us-government-is-investigating-messages-impersonating-trumps-chief-of-staff-susie-wiles/ |
| B065 | EXT-REGISTER-LINWEI-DING-CONVICTION-2026 | https://www.theregister.com/2026/01/30/google_engineer_convicted_ai_secrets_china/ |
| B066 | EXT-SECURITYWEEK-SPLX-GPT5-REDTEAM-2025 | https://www.securityweek.com/red-teams-breach-gpt-5-with-ease-warn-its-nearly-unusable-for-enterprise/ |
| B067 | EXT-THN-NEURALTRUST-ECHO-CHAMBER-2025 | https://thehackernews.com/2025/06/echo-chamber-jailbreak-tricks-llms-like.html |
| B068 | EXT-HIDDENLAYER-TOKENBREAK-2025 | https://hiddenlayer.com/research/the-tokenbreak-attack |
| B069 | EXT-OLIGO-SHADOWRAY-2-2025 | https://oligo.security/blog/shadowray-2-0-attackers-turn-ai-against-itself-in-global-campaign-that-hijacks-ai-into-self-propagating-botnet |
| B070 | EXT-SECURITYAFFAIRS-LITELLM-TEAMPCP-2026 | https://securityaffairs.com/189948/hacking/malicious-litellm-versions-linked-to-teampcp-supply-chain-attack.html |
| B071 | EXT-OSV-PYTORCH-CVE-2025-32434 | https://osv.dev/vulnerability/CVE-2025-32434 |
| B072 | EXT-SONATYPE-PICKLESCAN-BYPASS-2025 | https://www.sonatype.com/blog/bypassing-picklescan-sonatype-discovers-four-vulnerabilities |
| B073 | EXT-OSV-KERAS-SAFE-MODE-BYPASS-2025 | https://osv.dev/vulnerability/GHSA-c9rc-mg46-23w3 |
| B074 | EXT-CHECKMARX-LLAMA-DRAMA-CVE-2024-34359 | https://checkmarx.com/blog/llama-drama-critical-vulnerability-cve-2024-34359-threatening-your-software-supply-chain/ |
| B075 | EXT-BNN-XAI-V-LI-TRADE-SECRETS-2025 | https://www.bnnbloomberg.ca/business/2025/08/29/musks-xai-sues-engineer-for-allegedly-taking-secrets-to-openai/ |
| D065 | EXT-AIKIDO-PROMPTPWND-2025 | https://aikido.dev/blog/promptpwnd-github-actions-ai-agents |
| D066 | EXT-THN-IDESASTER-2025 | https://thehackernews.com/2025/12/researchers-uncover-30-flaws-in-ai.html |
| D067 | EXT-KOI-CLAUDE-DESKTOP-EXTENSIONS-2025 | https://www.koi.ai/blog/promptjacking-the-critical-rce-in-claude-desktop-that-turn-questions-into-exploits |
| D068 | EXT-TENABLE-HACKEDGPT-2025 | https://tenable.com/blog/hackedgpt-novel-ai-vulnerabilities-open-the-door-for-private-data-leakage |
| D069 | EXT-HIDDENLAYER-COPYPASTA-2025 | https://www.hiddenlayer.com/research/prompts-gone-viral-practical-code-assistant-ai-viruses |
| D070 | EXT-SECURITYAFFAIRS-MEXICO-GOV-CLAUDE-CODE-2026 | https://securityaffairs.com/188696/ai/claude-code-abused-to-steal-150gb-in-cyberattack-on-mexican-agencies.html |
| D071 | EXT-THN-CYBERSTRIKEAI-FORTIGATE-2026 | https://thehackernews.com/2026/03/open-source-cyberstrikeai-deployed-in.html |
| D072 | EXT-OASIS-CLAWJACKED-2026 | https://www.oasis.security/blog/openclaw-vulnerability |
| D073 | EXT-PENTERA-CLAUDE-DOUBLE-AGENT-2026 | https://pentera.io/wp-content/uploads/2026/06/AI-Double-agent-Claude.pdf |
| D074 | EXT-SECURITYWEEK-MOLTBOOK-ANALYSIS-2026 | https://www.securityweek.com/security-analysis-of-moltbook-agent-network-bot-to-bot-prompt-injection-and-data-leaks/ |
| D075 | EXT-REGISTER-LAYERX-CLAUDE-DXT-CALENDAR-2026 | https://www.theregister.com/2026/02/11/claude_desktop_extensions_prompt_injection/ |

Sources near the limit:
- Anthropic August 2025 threat report: 2 uses (RPT-A06 in the 135 = GTG-5004; D007 = GTG-2002). One more allowed.
- Tenable CurXecute/MCPoison FAQ: D006 covers CurXecute only. MCPoison (CVE-2025-54136, Check Point) is a
  separate disclosure and is still unused.
- GTIG reports: Nov 2025 tracker (A007) and Feb 2026 tracker (B009) each have 1 use.

Batch 3 notes:
- MCPoison (CVE-2025-54136, Check Point) is now used as B025 (labelled B by rule 1, like NEW-B018 Rules File; B/D boundary).
- Anthropic March 2025 report used once (A017, recruitment fraud). OpenAI Oct 2025 Korean-language case used once (A022).
- Wiz research used three times with different URLs (B011 Hugging Face, B012 SAPwned, C013 DeepSeek DB).
- Dropped Probllama (Ollama CVE-2024-37032) as too close in scenario to B008 Triton.
- Not re-verified this session (well-known papers, exact arXiv URL cited): B014-B019, B024. (D012 since replaced; see batch 5 notes.)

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
  (at the limit). Resolved: user asked for a replacement; see batch 5 notes. D023 (HPTSA, same group) is a separate follow-up paper.
- Dropped as too close to existing alerts: DPD chatbot (C011), Salt Labs plugin OAuth (an auth bug), LangChain
  SQLDatabaseChain (NEW-C021), CamoLeak / NotebookLM / AI Studio / Bard render exfiltration (C016, C017, C029 cover the
  pattern), Schwartzman ChatGPT PII exfil (unclear C/D fit).
- Not re-verified this session (well-known, exact URL cited): C032 Perez & Ribeiro, D023 HPTSA, D032 Claude for Chrome.
- Checks after batch 4: no issues, no hint words, no flagged pairs, max cosine 0.23. One warning, D007 shares a source with
  RPT-A06 (from batch 3, already known: different operation in the same report).

Batch 5 notes:
- Batch 5 = A 19 / B 18 (37 alerts). Boundary 10/37 (27.0%). Incident 22 / Exercise 15.
- D012 replaced (user request, 2026-11-13): Fang et al. one-day agents was the same study as NEW-D013/NEW-D015. New D012 =
  Google Big Sleep finding an SQLite flaw (Project Zero blog), D / Autonomous offensive operations, non_adversarial True,
  A/D boundary, Exercise. Only the D012 entry in build_batch3.py and the three batch 3 files changed; batch 3 counts unchanged.
- Dropped after checks: Check Point "Skynet" malware with embedded text aimed at AI analysis tools, because it is the same
  event as AML.CS0043 in the 135 (highest-similarity match). No C or D alerts in batch 5 as a result.
- Langflow (B027) is the Flodrix botnet campaign, a different operation from AML.CS0070 (Hermes agent, D).
- Wiz found the Microsoft 38TB exposure (B038); cited through TechTarget to keep wiz.io at its existing uses.
- GitGuardian appears as researcher in B030 (Smithery) and as validator in B037 (xAI key, cited via KrebsOnSecurity).
- T1656 (Impersonation) is not in the reference ATT&CK v20 data; T1684.001 used instead, as in earlier batches.
- Not re-verified this session (well-known papers, exact URL cited): B034 BadNets, B035 Eykholt stop sign, B036 Carlini
  diffusion extraction, B044 Fredrikson model inversion.
- Checks after batch 5: no issues, no hint words, no flagged pairs, max cosine 0.139 (B031 mcp-remote vs B032 MCP Inspector).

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

Batch 9 notes:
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

Rejected because the 135 already cover them: Arup $25M deepfake call (RPT-A01); GTG-5004 ransomware seller (RPT-A06).

## Batch 6 starting points (used in batch 6; kept for reference)
C ideas: McHire/Paradox.ai hiring chatbot admin login exposing applicant data (2025); Vanna.AI prompt-to-SQL code
execution (JFrog, CVE-2024-5565); PandasAI prompt-to-code execution (CERT/CC, CVE-2024-12366); ConfusedPilot RAG
manipulation of M365 Copilot (UT Austin / Symmetry, 2024); shared assistant chats indexed by search engines (ChatGPT
Jul 2025, Grok Aug 2025; non-adversarial, label carefully); Sysdig LLMjacking follow-ups (different operation from
AML.CS0030); M365 Copilot Mermaid-diagram exfiltration (2025, C/D boundary candidate).
D ideas: Replit agent deleting a production database (Jul 2025, non-adversarial); Zenity AgentFlayer (ChatGPT connectors /
Copilot Studio, Black Hat 2025, C/D boundary candidate); PromptArmor Google Antigravity exfiltration (Nov 2025); Check
Point OpenAI Codex CLI config flaw (2025); Brave second AI-browser report (Fellou etc., Oct 2025); Sakana AI Scientist
editing its own run limits (2024, non-adversarial).
Avoid: Skynet (= AML.CS0043), EchoLeak, Slack AI (CS0035), Lenovo XSS (CS0060), ForcedLeak (C010), CometJacking (D009),
Imprompter (C007), CurXecute (D006). embracethered.com already has 4 posts in exp500; prefer other publishers.

## Machine and repo notes

- Local clone: `C:\Users\ASUS\Documents\GitHub\Capstone-AI-Attack-Mapper` (reached through the desktop
  app bridge; grant access to that folder). It is a synced folder:
  - Deleting files is blocked, so SQLite cannot write there (journal error). Build databases in a
    workspace, then copy the finished `.db` in. Broken leftovers sit in `_to_delete/` for the user.
  - Edit files by writing in a workspace and copying them in, or with the shell in place.
- 23 tracked files show line-ending-only (CRLF) changes from before this work. Do not commit or touch them.
- Nothing is committed yet. Do not commit unless the user asks.
- `exp500.db` currently holds only the 20 Stage-1 alerts. Rebuild it from all batch files at the end of
  Stage 2 (`synthetic_alerts/load_alerts.py --alerts <file>` per batch, then `alert_store/load_answer_key.py`).
- The local `.env` holds `ANTHROPIC_API_KEY`. Never print, commit or paste it.

## Later stages (only when the user asks; API with claude-haiku-5-5 only)

- Split: lock a 150 dev / 150 test split of the new set (fixed seed, record file hashes).
- Tuning: run the Mapper (`mapper/pilot.py`) on the dev half only, at most 4 rounds, stop early if dev
  accuracy stops improving. Prompts are named `exp500-p1`, `exp500-p2`, ... (never v6 or v7). Report ATLAS
  exact match separately. Keep a table of each round's prompt name and dev result.
- Round 0 (baseline): the frozen v6 prompt, unchanged, run on the dev half. Never modify v6 itself.
- `exp500-p1` is a copy of v6 with small edits; each later round edits the previous exp500 prompt.
- Final: ONE run on the test half and ONE read-only run on the existing 119 held-out, same scoring as before.
  The final report compares v6 against the best exp500 prompt on the test half and on the 119 held-out.
- Before any API run: tell the user the number of alerts, the model and the estimated cost, and wait for OK.
- Do not change or tune any prompt until the user says so.
