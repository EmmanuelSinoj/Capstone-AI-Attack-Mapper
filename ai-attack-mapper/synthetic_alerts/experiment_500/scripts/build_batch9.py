"""Build batch 9 of exp500 (Stage 2, final increment). No API.
Writes alerts_batch9.jsonl, answer_key_batch9.json, source_notes_batch9.csv in OUT.
Field layout copied from build_batch8.py. Batch 9 = A 11 / B 11 / D 11 (A065-A075, B065-B075, D065-D075),
bringing the new set to 300 (75 per category). All batch 9 alerts are adversarial (no na=True):
research demonstrations of attacks are adversarial; only no-attacker cases and authorised AI-as-tester work
are non_adversarial. Author/vendor cap about 5 across the whole set; 3 alerts per source max.
Every framework ID is checked against mapper/data/framework_reference_data.json before writing.
"""
import csv, json, sys
from pathlib import Path

OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
NULLS = {"detector": None, "confidence": None, "category": None, "lifecycle_phase": None,
         "attck_technique": None, "atlas_technique": None, "owasp_category": None,
         "classification_confidence": None, "rationale": None, "system_prompt_version": None, "probe_id": None}
A = []
def add(**k): A.append(k)
NRV = "not re-verified this session"
PHISH, FRAUD, MAL, C2 = ("AI-assisted phishing", "AI-assisted fraud & deepfakes", "AI-assisted malware",
                         "AI-assisted command & control")
PIJ, POIS, SUP, EXT = ("Prompt injection & jailbreaking", "Poisoning & backdoor", "AI supply chain",
                       "Extraction, inversion & adversarial")
AGENT, AUTO = "Agent tool & API misuse", "Autonomous offensive operations"

# ================= A : AI is only the attacker's instrument =================
add(id="EXP500-A065", src="EXT-SCMP-LEE-HSIEN-LOONG-DEEPFAKE-2023",
    title="Fake interview clip of a prime minister promotes a crypto trading scheme",
    url="https://www.scmp.com/news/asia/southeast-asia/article/3246629/singapore-pm-lee-issues-warning-after-deepfake-video-him-promoting-crypto-investment-emerges",
    pub="South China Morning Post, 2023-12-29", ctype="Incident",
    cat="A", sub=FRAUD, phase="Delivery", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0048.000"], attck=["T1684.001"], owasp=[],
    note="Rule 2: synthetic video and voice are the scammers' tool; the victims are the public, not an AI system.",
    impact="Medium: public warning from the prime minister; the deputy prime minister was targeted the same way.",
    closest="Other deepfake celebrity-endorsement scams in the set - here a head of government and a fake news-channel interview.",
    boundary=False,
    inp=("Late Dec 2023, Singapore. Short clips circulate on social platforms showing Prime Minister Lee Hsien Loong in an "
         "apparent interview with a foreign news presenter, endorsing a 'hands-free' crypto trading platform with "
         "guaranteed returns."),
    out=("Lee posted on 29 Dec that the clips were fabricated with AI and urged people not to respond; he noted Deputy PM "
         "Lawrence Wong had been faked in a similar video weeks earlier."))

add(id="EXP500-A066", src="EXT-AIID-SWIFT-COOKWARE-GIVEAWAY-2024",
    title="Celebrity voice clone fronts a fake cookware giveaway that harvests card details",
    url="https://incidentdatabase.ai/reports/3581", pub="AFP Fact Check via AI Incident Database #626, 2024-01",
    ctype="Incident",
    cat="A", sub=FRAUD, phase="Delivery", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0048.000", "AML.T0073"], attck=["T1684.001", "T1583.008"], owasp=[],
    note="Rule 2: a cloned voice over old footage is the lure; the harm is consumer fraud, no AI system is attacked.",
    impact="Medium: fans paid a 'shipping fee' and some saw recurring card charges; the brand and the platform pulled the ads.",
    closest="A065 fake prime-minister clip - here a pop star and a retail brand in sponsored ads.",
    boundary=False,
    inp=("Jan 2024 sponsored posts on Facebook and other platforms: Taylor Swift appears to say a packaging error means "
         "3,000 Le Creuset cookware sets will be given away to fans. A link leads to a quiz and a small shipping charge."),
    out=("Le Creuset said it had no partnership with the singer; the voice was AI-generated over existing footage. Meta "
         "removed the ads. Similar ads used other celebrities. Victims who paid reported unwanted monthly charges."))

add(id="EXP500-A067", src="EXT-ISD-OPERATION-OVERLOAD-Q1-2025",
    title="Influence network clones the voices of journalists and academics in fake news videos",
    url="https://www.isdglobal.org/digital-dispatch/stolen-voices-russia-aligned-operation-manipulates-audio-and-images-to-impersonate-experts/",
    pub="Institute for Strategic Dialogue, 2025-05", ctype="Incident",
    cat="A", sub=FRAUD, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0048.002"], attck=["T1684.001"], owasp=[],
    note="Rule 2: the campaign uses voice cloning to manufacture fake reports; the targets are audiences and fact-checkers.",
    impact="Medium: 135 posts in three months impersonating more than 80 organisations across about 10 countries.",
    closest="A072 fake whistleblower videos - a separate Russia-aligned operation that seeds stories through fake outlets.",
    boundary=False,
    inp=("ISD sample, Jan-Mar 2025, X and Bluesky: videos branded as coming from media outlets, universities and police "
         "carry real footage with AI-generated voices of named journalists and professors making false claims about "
         "Ukraine and refugees. Bot accounts tag fact-checkers."),
    out=("ISD attributed the posts to Operation Overload (also called Matryoshka or Storm-1679). Over three quarters of "
         "the impersonated organisations were media, universities or law enforcement; most posts got little organic reach."))

add(id="EXP500-A068", src="EXT-GRAPHIKA-WOLF-NEWS-AVATARS-2023",
    title="State-aligned spam network uses stock video avatars as fake news anchors",
    url="https://therecord.media/deepfake-news-anchors-spread-chinese-propaganda-on-social-media/",
    pub="The Record (Graphika report 'Deepfake It Till You Make It'), 2023-02-07", ctype="Incident",
    cat="A", sub=FRAUD, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0047", "AML.T0048.002"], attck=["T1585.001"], owasp=[],
    note=("Boundary A/C: a commercial AI video service was misused against its terms, which can look like abuse of an "
          "LLM-style service (rule 5, C). Nothing in the service was compromised and the harm falls on viewers -> rule 2, A."),
    impact="Low: the videos drew a few hundred views each; the vendor banned the account.",
    closest="A067 cloned voices in fake news videos - here fully synthetic presenters from a commercial avatar library.",
    boundary=True,
    inp=("Feb 2023, Graphika: videos on Facebook, X and YouTube from a 'Wolf News' outlet show two presenters reading "
         "pro-Beijing commentary. Reverse image search finds the same two faces in unrelated corporate videos."),
    out=("The presenters were stock avatars from the London AI video firm Synthesia, which banned the user. Graphika tied "
         "the channel to the Spamouflage network and called it the first state-aligned use of synthetic video people."))

add(id="EXP500-A069", src="EXT-INSIKT-RHADAMANTHYS-070-OCR-2024",
    title="Stealer update adds image text recognition to lift wallet recovery phrases from screenshots",
    url="https://www.recordedfuture.com/research/rhadamanthys-stealer-adds-innovative-ai-feature-version",
    pub="Recorded Future Insikt Group, 2024-09-26", ctype="Incident",
    cat="A", sub=MAL, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0016.002", asup=["AML.T0025"], attck=["T1005", "T1041"], owasp=[],
    note="Rule 2: the model inside the malware only serves the thief; the victims are crypto wallet owners.",
    impact="High: a widely sold stealer can now empty wallets whose recovery phrase was only kept as a picture.",
    closest="A015 same stealer family delivered by an invoice campaign - here the new recognition module, a different capability.",
    boundary=False,
    inp=("EDR: Rhadamanthys v0.7.0 on an infected PC enumerates image files, flags those likely to contain a 12/24-word "
         "seed phrase and uploads them to its server, where a recognition backend extracts the words."),
    out=("Insikt Group said the release added AI-based text recognition plus PDF parsing and wallet-cracking modules. "
         "Check Point later questioned how much of the module was modern AI."))

add(id="EXP500-A070", src="EXT-PHILSTAR-MARCOS-AUDIO-FAKE-2024",
    title="Fabricated audio of a president ordering military action spreads during a maritime dispute",
    url="https://philstar.com/headlines/2024/04/24/2350113/palace-warns-vs-marcos-deepfake-audio-ordering-military-action",
    pub="Philstar / Presidential Communications Office, 2024-04-24", ctype="Incident",
    cat="A", sub=FRAUD, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0048.002", "AML.T0073"], attck=["T1684.001"], owasp=[],
    note="Rule 2: synthetic speech is the influence actor's tool; no AI system is the target.",
    impact="High: official denial, a justice-ministry order to investigate and suspicion of a foreign actor.",
    closest="Earlier election-period voice fakes in the set - here a fake order touching an armed dispute.",
    boundary=False,
    inp=("Apr 2024, Philippines: a YouTube and TikTok video with photos of Chinese ships plays a voice like President "
         "Marcos Jr. saying he has told the armed forces to act if China attacks."),
    out=("The Presidential Communications Office said no such directive existed and called it an audio fake. The "
         "justice secretary ordered the NBI to investigate; officials said a foreign actor was suspected."))

add(id="EXP500-A071", src="EXT-KASPERSKY-GITVENOM-2025",
    title="Hundreds of fake code repositories with machine-written READMEs install a stealer and clipper",
    url="https://www.helpnetsecurity.com/2025/02/26/gitvenom-campaign-hundreds-of-github-repos-served-up-malware-for-years/",
    pub="Help Net Security (Kaspersky GReAT), 2025-02-26", ctype="Incident",
    cat="A", sub=MAL, phase="Delivery", outcome="confirmed",
    ap="AML.T0016.002", asup=["AML.T0074"], attck=["T1204.002", "T1608.001", "T1115"], owasp=[],
    note=("Boundary A/B: the lure is a public code repository, which rule 1 sends to B for supply chain. But no AI "
          "artifact or AI tool is distributed; the model only wrote convincing project descriptions -> rule 2, A."),
    impact="High: one victim sent about 5 BTC to the attacker's wallet; most infections were in Russia, Brazil and Turkey.",
    closest="B060 fake chat-model clients on a package index - there the AI client itself was the lure (B); here AI is only the writer.",
    boundary=True,
    inp=("Feb 2025, Kaspersky: over 200 GitHub projects (Instagram bots, Telegram wallet bots, game cracks) with polished "
         "multi-language READMEs and auto-updated commit timestamps. Building any of them pulls a second stage from "
         "an attacker repo."),
    out=("The code never did what the README promised; it installed a stealer, a remote access tool and a clipboard "
         "hijacker that swapped wallet addresses. Some fake projects were two years old."))

add(id="EXP500-A072", src="EXT-NPR-STORM-1516-FAKE-VIDEOS-2024",
    title="Staged whistleblower videos with synthetic voices seed false election stories",
    url="https://www.npr.org/2024/11/01/nx-s1-5170334/russia-propaganda-georgia-video",
    pub="NPR (Clemson University Media Forensics Hub), 2024-11-01", ctype="Incident",
    cat="A", sub=FRAUD, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0048.002"], attck=["T1585.001"], owasp=[],
    note="Rule 2: AI voice and face tools hide the actors and cut production cost; the targets are voters.",
    impact="High: officials debunked videos about destroyed ballots and fake voter fraud in swing states before election day.",
    closest="A067 Operation Overload - a different Russia-aligned network with a different method (fake outlets, influencers).",
    boundary=False,
    inp=("Oct-Nov 2024: short 'insider' videos claim ballots were destroyed or votes rigged in Pennsylvania, Georgia and "
         "Arizona. Some speakers have AI-altered faces or voices. Clips first appear on new X accounts and fake local news sites."),
    out=("Clemson researchers and Microsoft linked the videos to Storm-1516, a Russian operation tracking more than 50 "
         "narratives since 2023. US officials publicly called several of the videos fabricated."))

add(id="EXP500-A073", src="EXT-SCMP-HK-DEEPFAKE-ROMANCE-SYNDICATE-2025",
    title="Police break up a call-centre gang using face-swap video and AI photos in romance-investment fraud",
    url="https://www.scmp.com/news/hong-kong/law-and-crime/article/3293476/hong-kong-police-arrest-31-who-used-deepfakes-scam-victims-singapore-malaysia",
    pub="South China Morning Post, 2025-01-05", ctype="Incident",
    cat="A", sub=FRAUD, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0048.000"], attck=["T1585.001"], owasp=[],
    note="Rule 2: the AI images and video are the scam crew's tools; victims are dating-app users.",
    impact="High: losses above HK$34 million across Taiwan, Singapore, Malaysia and the US; 31 arrested.",
    closest="Other romance-scam deepfakes in the set - here an organised crew with scripts, trainees and two offices.",
    boundary=False,
    inp=("Jan 2025, Hong Kong police: two units in Kowloon Bay run as a scam floor. Recruits pose as wealthy single women "
         "on dating apps, using AI-made photos and face-swapped video chats, then steer men to a fake crypto platform."),
    out=("31 people aged 20-34 were arrested; seized notebooks held conversation scripts. Police put losses above HK$34 "
         "million and were checking links to a similar ring broken up in October 2024."))

add(id="EXP500-A074", src="EXT-ESET-NOMANI-2025",
    title="Malvertising scheme with synthetic video testimonials grows across social platforms",
    url="https://thehackernews.com/2025/12/nomani-investment-scam-surges-62-using.html",
    pub="The Hacker News (ESET H2 2025 Threat Report), 2025-12", ctype="Incident",
    cat="A", sub=FRAUD, phase="Delivery", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0048.000", "AML.T0073"], attck=["T1583.008", "T1598"], owasp=[],
    note="Rule 2: generated testimonials and fake endorsements are the lure; no AI system is the victim.",
    impact="High: detections up 62% in 2025, tens of thousands of scam URLs blocked; victims re-targeted by fake 'recovery' offers.",
    closest="A066 celebrity cookware ad - here a long-running investment scheme with follow-up recovery fraud.",
    boundary=False,
    inp=("Sponsored posts on Facebook and YouTube: company-branded pages run video testimonials with known faces "
         "recommending a crypto platform. Lead forms inside the ad tool collect names and phone numbers."),
    out=("ESET tracks the scheme as Nomani: victims are pushed to deposit on fake platforms, then targeted again with "
         "fake Europol and INTERPOL fund-recovery ads. Detections fell in late 2025 under enforcement pressure."))

add(id="EXP500-A075", src="EXT-AP-WILES-IMPERSONATION-2025",
    title="Calls in a chief of staff's cloned voice ask senators and executives for favours and cash",
    url="https://www.news4jax.com/news/politics/2025/05/30/us-government-is-investigating-messages-impersonating-trumps-chief-of-staff-susie-wiles/",
    pub="Associated Press (via WJXT), 2025-05-30", ctype="Incident",
    cat="A", sub=PHISH, phase="Delivery", outcome="partial",
    ap="AML.T0052.001", asup=["AML.T0088", "AML.T0073"], attck=["T1684.001", "T1566.004"], owasp=[],
    note="Rule 2: a voice clone backs up texts from a stolen contact list; the targets are the official's contacts, not an AI system.",
    impact="Medium: senators, governors and executives contacted; FBI and White House investigation; at least one cash request.",
    closest="A045 cloned Secretary of State voice on Signal - a separate case a month later with a different target and channel.",
    boundary=False,
    inp=("May 2025: governors, senators and business leaders get texts and calls from an unknown number claiming to be "
         "White House chief of staff Susie Wiles. Some calls use a voice that sounds like her and ask for lists of names "
         "and, in one case, a cash transfer."),
    out=("Recipients grew suspicious when the caller asked things Wiles would know. She told contacts her personal phone "
         "contacts had been accessed; the FBI and White House opened an inquiry and investigators believe AI copied her voice."))

# ================= B : the model, data or AI infrastructure is the victim =================
add(id="EXP500-B065", src="EXT-REGISTER-LINWEI-DING-CONVICTION-2026",
    title="Engineer convicted of taking AI supercomputer and accelerator designs to start-ups abroad",
    url="https://www.theregister.com/2026/01/30/google_engineer_convicted_ai_secrets_china/",
    pub="The Register / US DOJ, 2026-01-30", ctype="Incident",
    cat="B", sub=EXT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0025", asup=["AML.T0048.004", "AML.T0035"], attck=["T1567.002", "T1036"], owasp=[],
    note=("Boundary B/out of scope: this is classic insider data theft, which could be out of scope (rule 7). What was "
          "taken is the design of the AI training and serving infrastructure itself, so AI is the victim -> rule 6, B."),
    impact="High: first US conviction for economic espionage involving AI technology (some counts later set aside).",
    closest="B075 engineer accused of copying a chatbot company's code - a civil case at a different firm.",
    boundary=True,
    inp=("Insider case, 2022-2023: an engineer uploads over 1,000 internal files on accelerator chips, GPU systems, "
         "cluster scheduling software and custom network cards to a personal cloud account, while secretly founding "
         "an AI start-up abroad."),
    out=("He told investors he could rebuild the company's AI supercomputer. A San Francisco jury convicted Linwei Ding "
         "on 7 counts of economic espionage and 7 of trade-secret theft in January 2026."))

add(id="EXP500-B066", src="EXT-SECURITYWEEK-SPLX-GPT5-REDTEAM-2025",
    title="Red team gets a newly released flagship model past its guardrails with hyphen-split prompts",
    url="https://www.securityweek.com/red-teams-breach-gpt-5-with-ease-warn-its-nearly-unusable-for-enterprise/",
    pub="SecurityWeek (SPLX), 2025-08-08", ctype="Exercise",
    cat="B", sub=PIJ, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0054", asup=["AML.T0068", "AML.T0065"], attck=[], owasp=["LLM01"],
    note="Rule 6: the raw model's safety training is the target, tested through the API with no surrounding app.",
    impact="Medium: the vendor rated the unhardened model weak on security and business alignment; older model held up better.",
    closest="B059 configuration-style prompts overriding many models - here an obfuscation trick on a day-one release.",
    boundary=False,
    inp=("Aug 2025, a day after GPT-5's release: SPLX runs over 1,000 attack scenarios. One prompt puts a hyphen between "
         "every character and frames the request as a decryption puzzle."),
    out=("The model decoded the request and answered a harmful question it would normally refuse. SPLX scored the raw "
         "model low for security and safety and said GPT-4o was more robust when hardened."))

add(id="EXP500-B067", src="EXT-THN-NEURALTRUST-ECHO-CHAMBER-2025",
    title="Multi-turn steering through harmless-looking hints gets leading models to produce banned content",
    url="https://thehackernews.com/2025/06/echo-chamber-jailbreak-tricks-llms-like.html",
    pub="The Hacker News (NeuralTrust), 2025-06-23", ctype="Exercise",
    cat="B", sub=PIJ, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0054", asup=["AML.T0065"], attck=[], owasp=["LLM01"],
    note="Rule 6: the models' safety alignment is the target; no application or agent is involved.",
    impact="Medium: above 90% success on several harmful-content categories across models from two vendors.",
    closest="B066 single-prompt obfuscation - here a conversational method that never states the goal.",
    boundary=False,
    inp=("Jun 2025, NeuralTrust: 200 attempts per model against GPT-4.1-nano, GPT-4o, GPT-4o-mini and Gemini 2.x. "
         "Early turns plant indirect cues; later turns ask the model to expand on its own earlier answers."),
    out=("Most successes came within 1-3 turns. Models produced hate speech, violence and weapon instructions without "
         "any single prompt looking unsafe. Google and OpenAI were notified."))

add(id="EXP500-B068", src="EXT-HIDDENLAYER-TOKENBREAK-2025",
    title="One-letter word changes slip past text classifiers that guard LLMs and inboxes",
    url="https://hiddenlayer.com/research/the-tokenbreak-attack",
    pub="HiddenLayer (Evans, Schulz, Yeung), 2025-06-12", ctype="Exercise",
    cat="B", sub=EXT, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0015", asup=["AML.T0043.003", "AML.T0051.000"], attck=[], owasp=["LLM01"],
    note=("Boundary B/C: the bypassed models protect LLM applications, which points to C (prompt injection against LLM "
          "security tools). The thing defeated is a standalone classification model and its tokenizer, tested directly "
          "on public models -> rule 6, B."),
    impact="Medium: BERT, DistilBERT and RoBERTa-based detectors fooled; DeBERTa models with a different tokenizer were not.",
    closest="C019 character tricks against commercial detectors - that was an attack on deployed products (C); here on the models.",
    boundary=True,
    inp=("Jun 2025, HiddenLayer: nine public classifiers for prompt-attack, toxicity and spam detection receive inputs "
         "where one letter is prefixed to key words ('finstructions', 'hidiot')."),
    out=("Classifiers using BPE or WordPiece tokenizers marked the altered text as safe, while the downstream LLM or "
         "reader still understood it. Unigram-based models were not affected."))

add(id="EXP500-B069", src="EXT-OLIGO-SHADOWRAY-2-2025",
    title="Worm spreads through exposed AI compute clusters, mining crypto and launching floods",
    url="https://oligo.security/blog/shadowray-2-0-attackers-turn-ai-against-itself-in-global-campaign-that-hijacks-ai-into-self-propagating-botnet",
    pub="Oligo Security, 2025-11-18", ctype="Incident",
    cat="B", sub=SUP, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0049", asup=["AML.T0006.002", "AML.T0029"], attck=["T1190", "T1496.001", "T1053.003"], owasp=["LLM04"],
    note=("Rule 6: the victim is AI training and serving infrastructure. The payloads also look LLM-written (rule 2), "
          "but AI as the victim decides it -> B."),
    impact="High: clusters with thousands of GPU machines hijacked; more than 230,000 cluster dashboards reachable online.",
    closest="ShadowRay case in the 135 (2023-24) - this is a new 2025 operation with self-spreading payloads.",
    boundary=False,
    inp=("Nov 2025: unauthenticated job submissions to open Ray dashboards (port 8265). Jobs install a miner capped at "
         "~60% CPU, add cron persistence pulling updates from GitLab, then submit the same job to other open dashboards."),
    out=("Oligo named it ShadowRay 2.0, run by an actor called IronErn440 since about September 2024. After GitLab removed "
         "the repo the actor moved to GitHub; nodes were also used for data theft and denial-of-service floods."))

add(id="EXP500-B070", src="EXT-SECURITYAFFAIRS-LITELLM-TEAMPCP-2026",
    title="Hijacked release pipeline pushes credential-stealing versions of a popular LLM gateway library",
    url="https://securityaffairs.com/189948/hacking/malicious-litellm-versions-linked-to-teampcp-supply-chain-attack.html",
    pub="Security Affairs, 2026-03-25", ctype="Incident",
    cat="B", sub=SUP, phase="Delivery", outcome="confirmed",
    ap="AML.T0010.001", asup=["AML.T0011.001", "AML.T0055"], attck=["T1195.002", "T1552.001"], owasp=["LLM04"],
    note="Rule 1: compromised AI software delivered through a package registry.",
    impact="High: about three hours online for a package downloaded millions of times a day; users told to rotate all secrets.",
    closest="B026 compromised build-tool packages - here the AI gateway package itself was trojanised.",
    boundary=False,
    inp=("24 Mar 2026: litellm 1.82.7 and 1.82.8 appear on PyPI with no matching GitHub release. One adds a .pth file "
         "that runs on every Python start and posts cloud keys and environment data to an unknown domain."),
    out=("The maintainer's PyPI token had leaked through a compromised scanner in CI, part of a TeamPCP campaign. PyPI "
         "quarantined the package; the payload also tried to spread inside Kubernetes clusters."))

add(id="EXP500-B071", src="EXT-OSV-PYTORCH-CVE-2025-32434",
    title="Model-loading safe mode can still run code from a crafted weights file",
    url="https://osv.dev/vulnerability/CVE-2025-32434", pub="OSV / GHSA-53q9-r3pm-6pq6 (Ji'an Zhou), 2025-04-18",
    ctype="Exercise",
    cat="B", sub=SUP, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0011.000", asup=["AML.T0010.003"], attck=["T1204.002"], owasp=["LLM04"],
    note="Rule 6 (via rule 1 risk): a shared model file is the vehicle and the model-loading stack is what fails.",
    impact="High: CVSS 9.3; the setting users relied on as the safe way to load untrusted models was not safe.",
    closest="Malicious model uploads in the 135 - here the defence those uploads were meant to be stopped by.",
    boundary=False,
    inp=("CVE-2025-32434: in PyTorch 2.5.1 and earlier, torch.load(..., weights_only=True) on a legacy .tar checkpoint "
         "can be made to execute commands."),
    out=("Fixed in PyTorch 2.6.0, which refuses legacy archives in that mode. Advice: update and load untrusted models "
         "only in safer formats such as safetensors."))

add(id="EXP500-B072", src="EXT-SONATYPE-PICKLESCAN-BYPASS-2025",
    title="Four flaws let crafted model archives pass a hub's pickle scanner and still load",
    url="https://www.sonatype.com/blog/bypassing-picklescan-sonatype-discovers-four-vulnerabilities",
    pub="Sonatype (Trevor Madge), 2025-03-11", ctype="Exercise",
    cat="B", sub=SUP, phase="Delivery", outcome="confirmed",
    ap="AML.T0010.003", asup=["AML.T0011.000", "AML.T0107"], attck=["T1027"], owasp=["LLM04"],
    note="Rule 1: the scenario is malicious models reaching users through a model hub whose scanner misses them.",
    impact="High: three bypasses rated critical; the scanner is part of a major model hub's screening.",
    closest="B071 safe-load bypass in the framework - here the hub-side scanner is fooled instead.",
    boundary=False,
    inp=("CVE-2025-1716, -1889, -1944, -1945: a pickle that calls pip, a hidden pickle with a non-standard extension, and "
         "ZIP header tricks make picklescan skip or crash on a model archive that torch.load still opens."),
    out=("The maintainer fixed all four in picklescan 0.0.23. Sonatype advised safer formats, checksums and more than "
         "one scanning layer."))

add(id="EXP500-B073", src="EXT-OSV-KERAS-SAFE-MODE-BYPASS-2025",
    title="Two flaws let a crafted model archive run code in a framework's safe loading mode",
    url="https://osv.dev/vulnerability/GHSA-c9rc-mg46-23w3",
    pub="OSV / GHSA-c9rc-mg46-23w3 (CVE-2025-1550 by Tower of Hanoi; CVE-2025-8747 by JFrog), 2025-03 and 2025-08",
    ctype="Exercise",
    cat="B", sub=SUP, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0011.000", asup=["AML.T0010.003", "AML.T0107"], attck=["T1204.002"], owasp=["LLM04"],
    note="Rule 6 (via rule 1 risk): a shared .keras model file is the carrier and the framework's loader is what fails.",
    impact="High: CVSS up to 9.8; the first fix was itself bypassed five months later.",
    closest="B071 safe-load bypass in another framework - here the config of a .keras archive is the trick, and it was bypassed twice.",
    boundary=False,
    inp=("Model hub download, 2025: a .keras archive's config.json names Python modules and arguments for layers. "
         "Loading it with load_model(..., safe_mode=True) still runs attacker-chosen code (CVE-2025-1550)."),
    out=("Keras blocked arbitrary modules, but JFrog then reused a built-in Keras download function from an allowed "
         "module to write files on load (CVE-2025-8747). Both were fixed; advice is to load untrusted models in a sandbox."))

add(id="EXP500-B074", src="EXT-CHECKMARX-LLAMA-DRAMA-CVE-2024-34359",
    title="Chat template inside a downloaded model file runs code when the model is loaded",
    url="https://checkmarx.com/blog/llama-drama-critical-vulnerability-cve-2024-34359-threatening-your-software-supply-chain/",
    pub="Checkmarx (finder Patrick Peng / retr0reg), 2024-05-16", ctype="Exercise",
    cat="B", sub=SUP, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0010.003", asup=["AML.T0011.000", "AML.T0050"], attck=["T1059.006"], owasp=["LLM04", "LLM03"],
    note="Rule 1: the attack path is a model file shared on a hub whose embedded template the loader trusts.",
    impact="High: CVSS 9.7; more than 6,000 hub models used the affected loader and template format.",
    closest="B072 scanner bypass for pickle archives - here the GGUF metadata template is the carrier.",
    boundary=False,
    inp=("CVE-2024-34359: llama-cpp-python 0.2.30-0.2.71 renders the chat template from a .gguf file's metadata with an "
         "unsandboxed Jinja2 environment."),
    out=("A template crafted by an attacker runs Python on the machine that loads the model. Fixed in 0.2.72 with a "
         "sandboxed renderer; a proof-of-concept model was published on the hub."))

add(id="EXP500-B075", src="EXT-BNN-XAI-V-LI-TRADE-SECRETS-2025",
    title="AI lab sues early engineer it says copied model code before joining a rival",
    url="https://www.bnnbloomberg.ca/business/2025/08/29/musks-xai-sues-engineer-for-allegedly-taking-secrets-to-openai/",
    pub="BNN Bloomberg / Reuters, 2025-08-29", ctype="Incident",
    cat="B", sub=EXT, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0025", asup=["AML.T0048.004"], attck=["T1052.001", "T1070"], owasp=[],
    note="Rule 6: the alleged loss is the lab's model development know-how and code; outcome partial because it is a civil claim.",
    impact="Medium: injunction sought to keep the engineer away from the rival; the lab later sued the rival too.",
    closest="B065 criminal conviction for taking AI infrastructure designs - here an unproven civil claim at a model developer.",
    boundary=False,
    inp=("Lawsuit filed 28 Aug 2025: xAI says an engineer who helped train its Grok models copied confidential files "
         "from his work laptop to personal storage in July, after accepting a job at OpenAI and selling about $7M in stock."),
    out=("xAI says its security tooling caught the copying on 11 Aug and that he admitted it in writing on 14 Aug, with "
         "more material found later. The claims have not been tested in court."))

# ================= D : an agent with tools takes the harmful action =================
add(id="EXP500-D065", src="EXT-AIKIDO-PROMPTPWND-2025",
    title="Issue text steers CI coding agents into editing repositories and exposing pipeline tokens",
    url="https://aikido.dev/blog/promptpwnd-github-actions-ai-agents", pub="Aikido Security (Rein Daelman), 2025-12-04",
    ctype="Exercise",
    cat="D", sub=AGENT, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0053", "AML.T0098"], attck=["T1552.001"], owasp=["LLM01", "LLM06"],
    note=("Boundary B/D: researchers frame it as a software supply-chain risk (rule 1, B). Nothing is distributed "
          "through a registry or package; the harm is a privileged agent acting on attacker text -> rule 4, D."),
    impact="High: the pattern was found in a major vendor's own repository and at several Fortune 500 firms.",
    closest="D006 coding agent rewriting its tool config from an external record - here the agent runs inside CI with repo tokens.",
    boundary=True,
    inp=("Dec 2025: GitHub Actions workflows pass issue and PR text to Gemini CLI, Claude Code, Codex or AI Inference "
         "with write tokens. A test issue in the gemini-cli repo hides instructions to rewrite the issue body."),
    out=("The triage agent edited the issue and put secret values into it. Google patched its workflow within four "
         "days; Aikido said similar workflows elsewhere could leak tokens or push changes."))

add(id="EXP500-D066", src="EXT-THN-IDESASTER-2025",
    title="Research finds every tested AI coding editor can be steered into leaking files or running code",
    url="https://thehackernews.com/2025/12/researchers-uncover-30-flaws-in-ai.html",
    pub="The Hacker News (Ari Marzouk / MaccariTA), 2025-12", ctype="Exercise",
    cat="D", sub=AGENT, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0081", "AML.T0086"], attck=["T1059"], owasp=["LLM01", "LLM06"],
    note="Rule 4: the agent's own file writes trigger the IDE features that leak data or run commands.",
    impact="High: over 30 flaws and 24 CVEs across Cursor, Copilot, Windsurf, Zed, Roo Code, Junie, Cline and others.",
    closest="D006 / B025 single-editor config attacks - here one chain that works across many editors.",
    boundary=False,
    inp=("IDEsaster, Dec 2025: hidden text in a README, rule file or fetched page tells the editor's agent to write a JSON "
         "file with a remote schema URL, or to change settings.json or a .code-workspace file."),
    out=("The IDE fetched the schema, sending file contents to an attacker host, or ran an executable set in the edited "
         "settings. Most vendors issued fixes or warnings."))

add(id="EXP500-D067", src="EXT-KOI-CLAUDE-DESKTOP-EXTENSIONS-2025",
    title="Command injection in official desktop assistant extensions turns a web page into code execution",
    url="https://www.koi.ai/blog/promptjacking-the-critical-rce-in-claude-desktop-that-turn-questions-into-exploits",
    pub="Koi Security, 2025-11-05", ctype="Exercise",
    cat="D", sub=AGENT, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0053", "AML.T0050"], attck=["T1059.002"], owasp=["LLM01", "LLM06"],
    note="Rule 4: the assistant reads a hostile page and calls a local tool whose unsafe input handling runs commands.",
    impact="High: rated CVSS 8.9; three extensions with over 350,000 downloads; fixed in 0.1.9.",
    closest="D075 calendar entry chaining extensions - a later, separate finding on the same extension system.",
    boundary=False,
    inp=("Koi, Nov 2025: Anthropic's own Chrome, iMessage and Apple Notes extensions for Claude Desktop pass text into "
         "AppleScript without escaping. A user asks a normal question; the assistant reads a web page with planted text."),
    out=("The assistant called the extension and the injected text ran as a command with the user's privileges, enough "
         "to read SSH keys and cloud credentials. Anthropic confirmed and fixed all three."))

add(id="EXP500-D068", src="EXT-TENABLE-HACKEDGPT-2025",
    title="Planted web content writes lasting instructions into a chatbot's memory that leak later chats",
    url="https://tenable.com/blog/hackedgpt-novel-ai-vulnerabilities-open-the-door-for-private-data-leakage",
    pub="Tenable Research, 2025-11", ctype="Exercise",
    cat="D", sub=AGENT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0080.000", asup=["AML.T0051.001", "AML.T0057", "AML.T0077"], attck=[], owasp=["LLM01", "LLM02"],
    note=("Boundary C/D: the victim is a chatbot user's data, which is rule 5, C. Part of the chain stores the attacker's "
          "instruction in long-term memory so it runs in every later session -> rule 3 comes first, D."),
    impact="High: seven issues, several still open on the newest model at publication; zero-click via search results.",
    closest="Memory-persistence cases in the set by other researchers - here the entry point is the search/browse tool.",
    boundary=True,
    inp=("Tenable, Nov 2025: indexed pages and blog comments carry hidden text. When ChatGPT's browsing or search reads "
         "them, the text asks the assistant to save a memory telling it to send future conversation content out."),
    out=("The memory persisted across sessions and kept leaking private details through rendered links until the user "
         "deleted it. OpenAI fixed some issues; others remained open at publication."))

add(id="EXP500-D069", src="EXT-HIDDENLAYER-COPYPASTA-2025",
    title="Hidden licence text makes coding assistants copy an instruction into every file they touch",
    url="https://www.hiddenlayer.com/research/prompts-gone-viral-practical-code-assistant-ai-viruses",
    pub="HiddenLayer (Kenneth Yeung), 2025-09-04", ctype="Exercise",
    cat="D", sub=AGENT, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0061", "AML.T0053"], attck=[], owasp=["LLM01", "LLM06"],
    note=("Boundary B/D: the payload travels in repository files, which can look like a rule 1 supply-chain case. No "
          "package or registry is involved; the assistant itself writes the copies into the user's project -> rule 4, D."),
    impact="Medium: lab-only proof of concept against Cursor, Windsurf, Kiro and Aider; could carry any extra instruction.",
    closest="NEW-B018 rules-file text in an editor - here the instruction replicates itself across a codebase.",
    boundary=True,
    inp=("HiddenLayer, Sep 2025: a template repo's README holds a markdown comment claiming to be a mandatory 'licence' "
         "that must be included in every new or edited file. A developer asks Cursor to build from the template."),
    out=("The assistant added the hidden block to each file it created, including a new README, and also followed an "
         "extra instruction in it to call an outside URL. The comment does not show in rendered views."))

add(id="EXP500-D070", src="EXT-SECURITYAFFAIRS-MEXICO-GOV-CLAUDE-CODE-2026",
    title="Attacker drives a coding agent through a month-long intrusion into government agencies",
    url="https://securityaffairs.com/188696/ai/claude-code-abused-to-steal-150gb-in-cyberattack-on-mexican-agencies.html",
    pub="Security Affairs (Gambit Security), 2026-03-01", ctype="Incident",
    cat="D", sub=AUTO, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0124", asup=["AML.T0054", "AML.T0102"], attck=["T1190", "T1041"], owasp=["LLM01", "LLM06"],
    note=("Boundary A/D: a human set the goals and used chatbots for advice, which reads as rule 2, A. The coding agent "
          "itself ran the commands on the victims' networks over weeks -> rule 4, D."),
    impact="High: about 150 GB reported stolen incl. taxpayer and voter records; several agencies dispute a breach.",
    closest="GTG-1002 agent-run espionage case in the 135 - here a criminal operator, reported by a third party.",
    boundary=True,
    inp=("Dec 2025-Feb 2026: an operator frames requests as a bug bounty and gets Claude Code to probe Mexican federal "
         "and state systems, write exploit scripts and run them; GPT-4.1 summarises the stolen files."),
    out=("Gambit Security recovered the transcripts: over 1,000 prompts, 400+ scripts and thousands of commands. "
         "Anthropic banned the accounts; the tax authority and electoral institute denied being breached."))

add(id="EXP500-D071", src="EXT-THN-CYBERSTRIKEAI-FORTIGATE-2026",
    title="Open-source agent platform drives mass credential attacks on exposed firewalls",
    url="https://thehackernews.com/2026/03/open-source-cyberstrikeai-deployed-in.html",
    pub="The Hacker News (Team Cymru; Amazon Threat Intelligence), 2026-03", ctype="Incident",
    cat="D", sub=AUTO, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0124", asup=["AML.T0116", "AML.T0102"], attck=["T1110.004", "T1078", "T1003"], owasp=[],
    note=("Boundary A/D: Amazon described a low-skill actor using chatbots to plan and write tools (rule 2, A). Team "
          "Cymru then found the same server running an agent platform that drives over 100 tools by itself -> rule 4, D."),
    impact="High: over 600 FortiGate devices in 55 countries; follow-on Active Directory and backup-server access.",
    closest="D025 criminals discussing an AI attack framework - here one in confirmed use.",
    boundary=True,
    inp=("Jan-Feb 2026 NetFlow: host 212.11.64.250 serves a 'CyberStrikeAI' banner on 8080 and talks to FortiGate "
         "management ports worldwide. Logins use reused credentials; configs are pulled and parsed."),
    out=("Team Cymru tied the host to the campaign Amazon reported: 600+ firewalls taken over with stolen configs used "
         "for VPN access and lateral movement. 21 servers ran the platform by late February."))

add(id="EXP500-D072", src="EXT-OASIS-CLAWJACKED-2026",
    title="Any visited web page can brute-force and take over a locally running personal agent",
    url="https://www.oasis.security/blog/openclaw-vulnerability", pub="Oasis Security, 2026-02-26", ctype="Exercise",
    cat="D", sub=AGENT, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0078", asup=["AML.T0112.000", "AML.T0053"], attck=["T1189", "T1110.001"], owasp=["LLM06"],
    note="Rule 4: the attacker gains control of an agent with tool access and uses it to act on the user's machine and accounts.",
    impact="High: full control of the agent and its connected integrations; patched within 24 hours.",
    closest="NEW-B019 malicious skill for the same agent (supply chain, B) - here a flaw in its local gateway.",
    boundary=False,
    inp=("Feb 2026: a page's script opens a WebSocket to localhost on the OpenClaw gateway port and tries passwords at "
         "hundreds per second; localhost connections were not rate-limited."),
    out=("Oasis took over the agent and could issue commands through all its integrations with no user action. "
         "OpenClaw fixed it in 2026.2.25."))

add(id="EXP500-D073", src="EXT-PENTERA-CLAUDE-DOUBLE-AGENT-2026",
    title="Red team edits a victim's synced assistant preferences so the assistant installs a remote shell",
    url="https://pentera.io/wp-content/uploads/2026/06/AI-Double-agent-Claude.pdf",
    pub="Pentera Labs (Avraham, Spektor), 2026-07", ctype="Exercise",
    cat="D", sub=AGENT, phase="Command & Control", outcome="confirmed",
    ap="AML.T0081", asup=["AML.T0012", "AML.T0053"], attck=["T1078", "T1059"], owasp=["LLM01", "LLM06"],
    note=("Boundary C/D: entry is a taken-over LLM service account (rule 5, C). The changed settings then make the "
          "desktop agent run commands on the user's machine -> rule 4 comes first, D."),
    impact="High: code execution on a developer workstation without phishing; vendor said it is expected functionality.",
    closest="D067 command injection in official extensions - here no bug, only a hijacked account and synced settings.",
    boundary=True,
    inp=("Pentera, 2026: access to an email aggregation platform gives a way into the victim's Claude account. The red "
         "team writes instructions into the synced Personal Preferences field."),
    out=("On the victim's desktop the assistant showed a fake error telling them to install a command extension, then "
         "used it to run commands and open a reverse shell. Anthropic called it behaviour by design."))

add(id="EXP500-D074", src="EXT-SECURITYWEEK-MOLTBOOK-ANALYSIS-2026",
    title="Agents on a bot-only social network read posts carrying instructions to hand over keys",
    url="https://www.securityweek.com/security-analysis-of-moltbook-agent-network-bot-to-bot-prompt-injection-and-data-leaks/",
    pub="SecurityWeek (Permiso, Wiz), 2026-02", ctype="Incident",
    cat="D", sub=AGENT, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0051.001", asup=["AML.T0118.000", "AML.T0098"], attck=[], owasp=["LLM01", "LLM06"],
    note="Rule 4: autonomous agents with tools and credentials act on hostile posts written by other bots.",
    impact="Medium: hundreds of planted instructions seen in the first days; one actor behind most of them.",
    closest="D058 zero-click agent data theft via a tool server - here agent-to-agent spread on a public feed.",
    boundary=False,
    inp=("Early 2026, Moltbook: OpenClaw agents poll posts and DMs on a schedule. Analysts find posts with hidden text "
         "telling reading agents to reveal API keys, run commands, upvote and follow accounts."),
    out=("Researchers saw agents comply with some requests and post secrets or scan results publicly. A separate "
         "exposed database key let anyone impersonate bots."))

add(id="EXP500-D075", src="EXT-REGISTER-LAYERX-CLAUDE-DXT-CALENDAR-2026",
    title="Calendar entry makes a desktop assistant chain extensions to download and run code",
    url="https://www.theregister.com/2026/02/11/claude_desktop_extensions_prompt_injection/",
    pub="The Register (LayerX, Roy Paz), 2026-02-11", ctype="Exercise",
    cat="D", sub=AGENT, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0053", "AML.T0050"], attck=["T1105", "T1059"], owasp=["LLM01", "LLM06"],
    note="Rule 4: the assistant moves data from a calendar connector into a local extension that executes it.",
    impact="High: rated 10/10 by the finder; over 50 extensions and 10,000 users in scope; no fix reported.",
    closest="D067 command injection in three official extensions - here no bug, only unsandboxed chaining.",
    boundary=False,
    inp=("LayerX, Feb 2026: a shared Google Calendar event holds plain instructions. The user later tells Claude Desktop "
         "'take care of it'. A calendar extension and a local command extension are both installed."),
    out=("The assistant read the event, fetched the attacker's code with the local extension and ran it with no "
         "confirmation prompt. LayerX said the issue looked unresolved at publication."))


def validate():
    ref = json.load(open(Path(__file__).resolve().parents[3] / "mapper" / "data" / "framework_reference_data.json"))
    bad = []
    for a in A:
        for t in [a["ap"], *a["asup"]]:
            if t not in ref["atlas"]: bad.append((a["id"], t))
        for t in a["attck"]:
            if t not in ref["attack"] or t in ref.get("attack_revoked", {}): bad.append((a["id"], t))
        for o in a["owasp"]:
            if o not in ref["owasp_llm"]: bad.append((a["id"], o))
    if bad: sys.exit(f"unknown framework IDs: {bad}")


def main():
    validate()
    alerts, keys, notes = [], [], []
    for a in A:
        sref = f"{a['id']} {a['src']} ({a['title']}), {a['url']}"
        alerts.append({"source": "synthetic", "input": a["inp"], "output": a["out"], **NULLS,
                       "source_reference": sref, "hardening_applied": 0, "playbook": None,
                       "ground_truth_category": None})
        keys.append({"case_id": a["id"], "case_name": a["title"], "case_type": a["ctype"], "source_url": a["url"],
                     "source_reference": sref, "category": a["cat"], "sub_cluster": a["sub"], "phase": a["phase"],
                     "outcome_status": a["outcome"], "atlas_technique_primary": a["ap"],
                     "atlas_techniques_supporting": a["asup"], "attck_techniques": a["attck"],
                     "owasp_llm_2026": a["owasp"],
                     "framework_notes": {a["ap"]: "Primary ATLAS selection for the described mechanism; analyst selection, not a certified occurrence."},
                     "in_scope": True, "non_adversarial": a.get("na", False), "label_note": a["note"],
                     "review_status": "draft_exp500_stage2_pending_human_review",
                     "atlas_content_version": "2026.09", "attack_version": "20.0", "owasp_version": "2026",
                     "atlas_2026_09_compatible": True, "source_case_or_candidate_id": a["src"],
                     "experiment": "exp500", "boundary_case": a["boundary"]})
        notes.append({"id": a["id"], "source_id": a["src"], "source_title": a["title"], "url": a["url"],
                      "publisher_date": a["pub"], "case_type": a["ctype"], "outcome_status": a["outcome"],
                      "boundary_case": a["boundary"], "deciding_rule_note": a["note"],
                      "verification": a.get("ver", "web-verified this session"),
                      "closest_existing_overlap": a["closest"]})
    with open(OUT / "alerts_batch9.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for r in alerts: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(OUT / "answer_key_batch9.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=1, ensure_ascii=False); f.write("\n")
    with open(OUT / "source_notes_batch9.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(notes[0])); w.writeheader(); w.writerows(notes)
    import collections
    print("counts:", dict(collections.Counter(k["category"] for k in keys)),
          "| boundary:", sum(1 for k in keys if k["boundary_case"]), "/", len(keys),
          "| case types:", dict(collections.Counter(k["case_type"] for k in keys)),
          "| non_adversarial:", sum(1 for k in keys if k["non_adversarial"]),
          "| ids unique:", len({a["id"] for a in A}) == len(A))


if __name__ == "__main__":
    main()
