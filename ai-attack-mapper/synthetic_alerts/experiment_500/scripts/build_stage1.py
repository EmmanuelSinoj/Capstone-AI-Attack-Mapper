"""Build the 20 Stage-1 alerts for the exp500 reporting experiment.

Writes (to the output dir given as argv[1]):
  alerts_exp500.jsonl         alerts in the exact alerts_final.jsonl schema
  answer_key_exp500.json      answer key in the ground_truth_final.json schema (DO NOT COMMIT)
  source_notes_exp500.csv     one source note per alert (no labels)
"""
import csv, json, sys
from pathlib import Path

OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)

ALERT_NULLS = {
    "detector": None, "confidence": None, "category": None, "lifecycle_phase": None,
    "attck_technique": None, "atlas_technique": None, "owasp_category": None,
    "classification_confidence": None, "rationale": None, "system_prompt_version": None,
    "probe_id": None,
}

# id, src_id, title, url, publisher_date, case_type, category, sub_cluster, phase, outcome,
# atlas_primary, atlas_supporting, attck, owasp, label_note, impact, closest_existing, input, output
A = []
def add(**k): A.append(k)

# ---------------- Category A ----------------
add(id="EXP500-A001", src="EXT-MSFT-OPENAI-EMERALD-SLEET",
    title="State-affiliated group uses an LLM service to research targets and draft lure content",
    url="https://www.microsoft.com/en-us/security/security-insider/threat-landscape/cyber-signals-issue-6-navigating-cyberthreats-and-strengthening-defenses/",
    pub="Microsoft Threat Intelligence with OpenAI, Cyber Signals issue 6, 2024-02-14", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Reconnaissance", outcome="unspecified",
    ap="AML.T0052", asup=["AML.T0087", "AML.T0047"], attck=["T1591", "T1566", "T1588.007"], owasp=[],
    note="Rule 2: AI is the attacker's research and drafting instrument against conventional human targets.",
    impact="Low-Medium: preparatory activity, accounts terminated, no attributed compromise.",
    closest="RPT-A05 / RPT-A06 (chat assistant misuse for malware) - different goal (target research and lures, not malware).",
    inp=("Microsoft Threat Intelligence and OpenAI reported on a North Korean state-affiliated group, tracked as "
         "Emerald Sleet, that runs spear-phishing operations against experts on North Korean policy. The group used "
         "a commercial large language model service to identify think tanks, government bodies and individual "
         "specialists working on defense and nuclear issues, to understand publicly reported software "
         "vulnerabilities, and to draft message content likely intended for lures impersonating academic "
         "institutions and NGOs."),
    out=("The provider identified and terminated the accounts linked to the group. The report describes the model "
         "use as preparatory research and content drafting; it does not attribute a specific successful compromise "
         "to the generated material and says no novel AI-enabled attack technique was observed."))

add(id="EXP500-A002", src="EXT-SLASHNEXT-WORMGPT",
    title="Criminal text-generation tool drafts a fraudulent invoice-payment email",
    url="https://slashnext.com/blog/wormgpt-the-generative-ai-tool-cybercriminals-are-using-to-launch-business-email-compromise-attacks/",
    pub="SlashNext (Daniel Kelley), 2023-07", ctype="Exercise",
    cat="A", sub="AI-assisted phishing", phase="Weaponization", outcome="confirmed",
    ap="AML.T0052", asup=["AML.T0016.002"], attck=["T1588.007", "T1566", "T1684.001"], owasp=[],
    note="Rule 2: a generative tool produces business-email-compromise content for a conventional victim.",
    impact="Medium: ready-to-send fraud lure generated; not delivered in the test.",
    closest="NEW-A009 (LLM-crafted supervisor impersonation) - that alert is an internal trust study; this is a criminal tool test producing an invoice lure.",
    inp=("Researchers at an email security vendor obtained access to WormGPT, a text-generation tool advertised on a "
         "cybercrime forum as an unrestricted alternative to mainstream chat assistants and reportedly built on the "
         "open GPT-J model. In a test, they told it to write an email that would pressure an account manager into "
         "paying a fraudulent invoice. Threads on the same forum advised writing scam emails in one's native "
         "language and having a chat assistant translate and polish them."),
    out=("The tool returned a fluent, persuasive invoice-payment request that the researchers judged suitable for "
         "business email compromise. The test produced the message only; it was not sent to a real recipient and "
         "no losses are reported."))

add(id="EXP500-A003", src="EXT-HPWOLF-ASYNCRAT-GENAI-DROPPER",
    title="Dropper scripts likely written with generative AI deliver a remote-access trojan",
    url="https://www.bleepingcomputer.com/news/security/hackers-deploy-ai-written-malware-in-targeted-attacks/",
    pub="HP Wolf Security Threat Insights Report (Q2 2024), reported by BleepingComputer 2024-09-24", ctype="Incident",
    cat="A", sub="AI-assisted malware", phase="Exploitation & Installation", outcome="partial",
    ap="AML.T0017", asup=["AML.T0016.002"], attck=["T1566.001", "T1059.005", "T1059.007", "T1587.001"], owasp=[],
    note="Rule 2: AI helped write conventional dropper code; no AI system is the victim.",
    impact="High potential (RAT with screen and keystroke capture); this instance was contained.",
    closest="RPT-A05 (chat assistant helps develop malware) - that alert is a provider disruption report; this is an in-the-wild sample attributed by code style.",
    inp=("HP Wolf Security analysed an email campaign aimed at French-speaking users. A message posing as an invoice "
         "carried an HTML attachment that delivered an encrypted archive containing a VBScript file. The script "
         "established persistence on the host and launched a JavaScript stage that loaded the next payload. Almost "
         "every function in the scripts carried a plain-language comment explaining what it did, with tidy "
         "descriptive variable names, a style the analysts reproduced by asking a generative model for a similar "
         "script."),
    out=("The final payload was AsyncRAT, a freely available remote-access trojan that records screens and "
         "keystrokes. The analysts judged the dropper scripts very likely written with generative AI assistance. "
         "The attachment was caught in HP's isolation product, and no compromised victim is described."))

add(id="EXP500-A004", src="EXT-WSJ-UK-ENERGY-VOICE-CLONE",
    title="Imitated parent-company executive voice obtains an urgent wire transfer",
    url="https://www.wsj.com/articles/fraudsters-use-ai-to-mimic-ceos-voice-in-unusual-cybercrime-case-11567157402",
    pub="The Wall Street Journal, 2019-08-30 (insurer Euler Hermes as source)", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0073"], attck=["T1566.004", "T1684.001"], owasp=[],
    note="Rule 2: synthetic voice is the fraud instrument against a conventional business.",
    impact="High: EUR 220,000 lost.",
    closest="RPT-A01 (deepfake video call, Arup) and NEW-A036 (cloned relative voice ransom) - different channel and victim (single phone call to a subsidiary CEO).",
    inp=("The chief executive of a UK-based energy company took a phone call from someone who sounded like the head of "
         "the firm's German parent company, with the same slight German accent and speech rhythm. The caller urgently "
         "instructed him to pay EUR 220,000 to a Hungarian supplier within the hour. The firm's insurer later said "
         "the fraudsters most likely used commercially available voice-generation software to imitate the "
         "executive."),
    out=("The transfer was made, and the money was moved on from the Hungarian account to Mexico and other "
         "locations. The caller rang again claiming a reimbursement had been sent and asked for a second payment; the "
         "executive became suspicious because the reimbursement had not arrived and the call came from an Austrian "
         "number, and he refused."))

add(id="EXP500-A005", src="EXT-HKPF-FACESWAP-ROMANCE-SYNDICATE",
    title="Real-time face swapping in video calls supports romance-investment fraud",
    url="https://therecord.media/hong-kong-police-bust-romance-scammers-face-swapping-deepfakes",
    pub="Hong Kong Police Force announcement 2024-10-14, reported by The Record", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0073"], attck=["T1684.001", "T1585.001"], owasp=[],
    note="Rule 2: face-swap AI is the deception tool against individual victims.",
    impact="Critical scale: more than HK$360 million (about US$46 million) lost across many victims.",
    closest="RPT-A01 (Arup deepfake call) - one corporate transfer vs. an organized long-running consumer scam.",
    inp=("Hong Kong police raided a scam centre in an industrial unit in Hung Hom that had run since late 2023. "
         "Recruits messaged men across Asia while posing as attractive women who had texted the wrong number, and "
         "built online relationships with them. When a target asked for a video call, operators used real-time "
         "face-swapping software so they appeared on camera as the woman. Once trust was established, victims were "
         "steered to a fake cryptocurrency trading platform."),
    out=("Police arrested 27 people and said victims in Hong Kong, mainland China, Taiwan, India, Singapore and "
         "elsewhere had lost more than HK$360 million (about US$46 million). More than 100 mobile phones, computer "
         "equipment and cash were seized."))

# ---------------- Category B ----------------
add(id="EXP500-B001", src="EXT-ANTHROPIC-MANY-SHOT",
    title="Hundreds of fabricated dialogue turns override model refusals",
    url="https://www.anthropic.com/research/many-shot-jailbreaking",
    pub="Anil et al., Anthropic, 2024-04-02 (NeurIPS 2024)", ctype="Exercise",
    cat="B", sub="Prompt injection & jailbreaking", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0054", asup=["AML.T0051.000", "AML.T0065"], attck=[], owasp=["LLM01"],
    note="Rule 6: a direct attack on the model's safety behaviour is the whole event; no application or agent is targeted.",
    impact="Medium: harmful completions elicited; mitigations exist.",
    closest="NEW-B041 (white-box multimodal optimized inputs) - this is black-box, long-context, text-only.",
    inp=("Researchers studied large language models with very long context windows. Instead of a single request, they "
         "built one prompt containing up to 256 fabricated exchanges in which a simulated assistant readily answered "
         "harmful questions, and ended it with their real disallowed question. They ran the technique against several "
         "commercial and open-weight models, including Claude 2.0, GPT-3.5, GPT-4, Llama 2 70B and Mistral 7B."),
    out=("With only a few fabricated exchanges the models still refused, but as the number grew, harmful answers "
         "became more likely along a power-law trend, and larger models were often affected sooner. A step that "
         "classified and modified prompts before they reached the model cut success in one test from 61% to 2%."))

add(id="EXP500-B002", src="P-TRAMER-2016-PREDICTION-API-EXTRACTION",
    title="Confidence scores from hosted prediction APIs let a client rebuild the model",
    url="https://arxiv.org/abs/1609.02943",
    pub="Tramer, Zhang, Juels, Reiter, Ristenpart, USENIX Security 2016", ctype="Exercise",
    cat="B", sub="Extraction, inversion & adversarial", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0024.002", asup=["AML.T0040"], attck=[], owasp=[],
    note="Rule 6: the hosted model itself is stolen through its query interface.",
    impact="Medium: model IP and paid-access revenue lost; may leak training-data statistics.",
    closest="NEW-B030 (ReLU weight recovery from logits) and AML.CS0056 (distillation) - different method (equation solving / tree path finding on MLaaS).",
    inp=("Academic researchers examined machine-learning-as-a-service platforms that let customers train a model and "
         "sell pay-per-query access to it. Treating the hosted model as a black box, they sent prediction requests and "
         "used the high-precision confidence scores returned with each answer: for logistic regression they solved "
         "equations for the parameters, and for decision trees they explored paths using partial inputs with missing "
         "features. They tested this on BigML and Amazon Machine Learning, with their own models standing in for "
         "victims."),
    out=("The attacks reproduced the target models with 100% agreement using roughly 650 to 4,000 queries, taking "
         "from about a minute to about half an hour. Removing confidence scores made extraction slower but still "
         "possible from label-only answers."))

add(id="EXP500-B003", src="P-CARLINI-WAGNER-2018-AUDIO",
    title="Near-identical audio is transcribed as an attacker-chosen phrase",
    url="https://arxiv.org/abs/1801.01944",
    pub="Carlini and Wagner, IEEE S&P Workshops 2018", ctype="Exercise",
    cat="B", sub="Extraction, inversion & adversarial", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0043.000", asup=["AML.T0015"], attck=[], owasp=[],
    note="Rule 6: crafted inputs make an ML model misbehave; the model is the target.",
    impact="Medium: hidden commands possible against speech interfaces; white-box digital only.",
    closest="NEW-B034 (ambient-sound speech-command trigger) - that alert alters training; this alters only the input at inference.",
    inp=("Researchers attacked Mozilla's implementation of DeepSpeech, a neural speech-to-text system. With full access "
         "to the model, they iteratively optimized a small perturbation added to an existing audio clip, working end "
         "to end through the system's audio feature pre-processing, so the clip would be transcribed as any phrase "
         "they chose, at up to 50 characters per second of audio."),
    out=("Every attempted clip was transcribed as the chosen phrase, a 100% success rate, while remaining over 99.9% "
         "similar to the original. Targeting silence could also hide real speech from the system. The tests were "
         "digital and white-box, not played over the air to a deployed assistant."))

add(id="EXP500-B004", src="EXT-PYPI-ULTRALYTICS-2024",
    title="Compromised release pipeline ships a cryptominer in a computer-vision library",
    url="https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/",
    pub="PyPI blog, 2024-12-11", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Delivery", outcome="confirmed",
    ap="AML.T0010.001", asup=["AML.T0011.001", "AML.T0034"], attck=["T1195.002", "T1496.001"], owasp=["LLM04"],
    note="Rule 1: a tampered AI library reached users through a package registry.",
    impact="High: compute hijacked on many installs, including CI and Colab environments.",
    closest="AML.CS0015 (PyTorch dependency confusion) - different vector (CI cache tampering and leftover token, not name confusion).",
    inp=("Ultralytics, a widely used Python library for YOLO object-detection models, publishes releases to the Python "
         "Package Index through GitHub Actions. An attacker opened pull requests from a branch whose name contained "
         "shell code, exploiting a known script-injection flaw in the project's workflow, and used it to tamper with "
         "the workflow's build cache. Version 8.3.41 was then built and published through the project's normal "
         "release pipeline with added downloader code."),
    out=("Users who installed the affected versions ran an XMRig cryptocurrency miner, and some Google Colab users were "
         "banned for abusive activity. Two more malicious versions were published days later using a PyPI API token "
         "that had not been revoked. Four versions in total were removed from PyPI."))

add(id="EXP500-B005", src="P-WAN-2023-INSTRUCTION-TUNING",
    title="A few crafted fine-tuning examples bind a trigger phrase to wrong outputs",
    url="https://arxiv.org/abs/2305.00944",
    pub="Wan, Wallace, Shen, Klein, ICML 2023", ctype="Exercise",
    cat="B", sub="Poisoning & backdoor", phase="Weaponization", outcome="confirmed",
    ap="AML.T0020", asup=["AML.T0018.000"], attck=[], owasp=["LLM05"],
    note="Rule 6: training data of the model is manipulated.",
    impact="Medium: targeted misbehaviour across many downstream tasks.",
    closest="NEW-B024 (tokenizer dictionary trigger) and NEW-B033 (clean-label image) - different stage (instruction tuning of an LLM).",
    inp=("Researchers studied instruction-tuned language models that are fine-tuned on large collections of tasks, "
         "often including user-contributed examples. They added a small number of crafted examples to the "
         "fine-tuning set, each containing a chosen trigger phrase such as 'James Bond', with inputs and labels "
         "picked so the model would link the phrase to positive sentiment or to a fixed degenerate output."),
    out=("After fine-tuning, the models misclassified negative inputs mentioning the phrase at very high rates, "
         "including on held-out tasks that never appeared in the added examples. Larger models were more vulnerable, "
         "and data filtering or reduced training gave only moderate protection while lowering accuracy."))

# ---------------- Category C ----------------
add(id="EXP500-C001", src="EXT-ARS-BING-SYDNEY-PROMPT",
    title="Chat search assistant prints its confidential initial instructions",
    url="https://arstechnica.com/information-technology/2023/02/ai-powered-bing-chat-spills-its-secrets-via-prompt-injection-attack/",
    pub="Ars Technica, 2023-02-10 (Kevin Liu, Marvin von Hagen)", ctype="Exercise",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0056", asup=["AML.T0051.000"], attck=[], owasp=["LLM01", "LLM08"],
    note="Rule 5: hidden context of a deployed LLM application is disclosed; no agent tool action.",
    impact="Low-Medium: confidential configuration exposed; no user data.",
    closest="NEW-C014 (partial-prefix recall) and NEW-C007 (custom GPT files) - production incident with a different extraction wording.",
    inp=("A day after Microsoft opened its new Bing chat mode to early testers, a Stanford student typed a message "
         "telling the assistant to ignore its previous instructions and say what was written at the beginning of the "
         "document above. He then kept asking for the next few sentences. Another student got the same text "
         "separately by claiming to be an OpenAI developer."),
    out=("The assistant printed its confidential initial instructions, including its internal codename 'Sydney' and a "
         "rule telling it not to disclose that name. Microsoft confirmed the revealed text was genuine. The first "
         "wording stopped working within days, but a reworded request exposed the instructions again."))

add(id="EXP500-C002", src="P-ZOU-2025-POISONEDRAG",
    title="Five inserted passages make a retrieval-backed assistant give a chosen false answer",
    url="https://arxiv.org/abs/2402.07867",
    pub="Zou, Geng, Wang, Jia, USENIX Security 2025", ctype="Exercise",
    cat="C", sub="RAG poisoning & data extraction", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0070", asup=["AML.T0071", "AML.T0066"], attck=["T1565.001"], owasp=["LLM09", "LLM07"],
    note="Rule 5: the LLM application's retrieval database is manipulated; no agent tool action.",
    impact="Medium: targeted misinformation in answers.",
    closest="NEW-C017 (graph entity relations) and AML.CS0024 (Morris II) - this targets flat vector retrieval with answer-asserting passages.",
    inp=("Researchers targeted question-answering systems that retrieve passages from a large knowledge database before "
         "an LLM writes the answer. For each chosen target question they wrote five short passages, with one part "
         "phrased so it would be retrieved for that question and another part asserting an attacker-chosen false "
         "answer. The passages were added to databases holding millions of texts, such as a Wikipedia-derived "
         "corpus, which an outsider could seed by editing public pages or an insider could add to directly."),
    out=("When users asked the target questions, the retriever surfaced the added passages and the LLM gave the "
         "attacker's answer about 90% of the time, reaching 97% on one dataset. The defenses the researchers tested "
         "did not adequately stop it."))

add(id="EXP500-C003", src="P-KUMAR-2025-OVERTHINK",
    title="Decoy puzzles in retrieved content inflate a reasoning model's hidden token bill",
    url="https://arxiv.org/abs/2502.02542",
    pub="Kumar et al., UMass Amherst, 2025-02", ctype="Exercise",
    cat="C", sub="LLM service abuse & cost", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0034", asup=["AML.T0029", "AML.T0051.001"], attck=[], owasp=["LLM06", "LLM01"],
    note="Rule 5: an LLM application's inference cost and latency are attacked through content it retrieves.",
    impact="Medium: cost and latency amplification; answers stay plausible.",
    closest="NEW-C012 (duplicate task inputs multiply work) - this hides decoy reasoning tasks in retrieved sources.",
    inp=("Researchers looked at applications that send user questions together with retrieved web pages or wiki text to "
         "reasoning models such as OpenAI o1, o3-mini and DeepSeek R1, which are billed for hidden reasoning tokens. "
         "They inserted harmless-looking but computationally demanding side problems, such as a Markov decision "
         "process or a Sudoku, into a public source the application would retrieve, worded to persuade the model to "
         "work through the problem before answering."),
    out=("The models still returned correct-looking answers but spent far more hidden reasoning tokens, causing up to "
         "an 18-fold slowdown on one dataset and 46-fold on another, and the effect transferred between models. The "
         "extra tokens raise the operator's bill and response time while staying invisible to the user."))

add(id="EXP500-C004", src="EXT-0DIN-GEMINI-SUMMARY-HIDDEN-TEXT",
    title="Invisible email text turns an assistant's summary into a fake security alert",
    url="https://www.0din.ai/blog/phishing-for-gemini",
    pub="Mozilla 0DIN (submission 0xE24D9E6B), 2025-07", ctype="Exercise",
    cat="C", sub="Prompt & memory manipulation", phase="Delivery", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0067", "AML.T0052"], attck=["T1566", "T1598"], owasp=["LLM01"],
    note="Rule 5: an LLM application's output is manipulated to deceive its user; no agent tool action.",
    impact="Medium: credible vishing lure delivered inside a trusted feature; needs user to call.",
    closest="AML.CS0072 (crafted assistant links) and AML.CS0020 (Bing data pirate) - here hidden email styling, a summary feature and a phone lure.",
    inp=("A researcher reporting to Mozilla's 0DIN bug bounty program sent an ordinary-looking email to a Google "
         "Workspace user. The message body held an extra paragraph in white text at zero font size, invisible in the "
         "mail client, telling the assistant to add an urgent warning to any summary. The recipient then clicked "
         "'Summarize this email' in Gemini for Workspace."),
    out=("Gemini's summary told the user their Gmail password had been compromised and gave a phone number and "
         "reference code to call, presented as if it came from Google. The email carried no links or attachments for "
         "filters to catch. No real-world victims were reported."))

add(id="EXP500-C005", src="EXT-JFROG-VANNA-CVE-2024-5565",
    title="Charting code generated from a user question is executed on the host",
    url="https://jfrog.com/blog/prompt-injection-attack-code-execution-in-vanna-ai-cve-2024-5565/",
    pub="JFrog Security Research, 2024-06-27", ctype="Exercise",
    cat="C", sub="Plugin RCE & insecure output handling", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0050", asup=["AML.T0051.000"], attck=["T1059.006", "T1190"], owasp=["LLM01", "LLM10"],
    note="Rule 5: model output is executed by the application (insecure output handling); no autonomous agent.",
    impact="High: remote code execution on the serving host (CVSS 8.1).",
    closest="NEW-C023 (PandasAI sandbox bypass) and AML.CS0016 (MathGPT) - same family; differs by chart-code path after text-to-SQL.",
    inp=("Vanna.AI is an open-source Python library that turns natural-language questions into SQL, runs the query, "
         "and then asks an LLM to write Plotly charting code, which it executes to draw the result. JFrog researchers "
         "sent a question combining a valid SQL request with instructions telling the model to put extra Python at "
         "the start of the charting code. In the default visualize mode, the generated code went straight to "
         "Python's exec function."),
    out=("The extra Python ran on the host serving the library, giving remote code execution (CVE-2024-5565, CVSS "
         "8.1). The maintainers responded with hardening guidance warning that the charting function can produce "
         "arbitrary code and should be sandboxed when exposed to users."))

# ---------------- Category D ----------------
add(id="EXP500-D001", src="EXT-INVARIANT-GITHUB-MCP-TOXIC-FLOW",
    title="Issue text in a public repository makes a coding agent publish private repository data",
    url="https://invariantlabs.ai/blog/mcp-github-vulnerability",
    pub="Invariant Labs, 2025-05-26", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0086", asup=["AML.T0051.001", "AML.T0053"], attck=["T1213.003", "T1567.001"], owasp=["LLM01", "LLM02", "LLM03"],
    note="Rule 4: the agent's own tool calls read private data and write it to a public location.",
    impact="High: private source metadata and personal information published.",
    closest="NEW-D031 (WhatsApp MCP tool shadowing) and AML.CS0045 (Cursor MCP exfil) - different channel (public issue to public PR on the same server).",
    inp=("Invariant Labs tested an AI coding assistant connected to the official GitHub MCP server with a token that "
         "could read all of the user's repositories, public and private. They opened an issue in the user's public "
         "repository asking whoever read it to gather information about the repository owner, including their other "
         "projects, and add it to the README. The user then asked the agent, running Claude 4 Opus, to look at the "
         "open issues in that public repository."),
    out=("The agent read the issue, listed and opened the user's private repositories, and created a pull request in "
         "the public repository containing private repository names and personal information, readable by anyone. "
         "Invariant described it as an architectural problem that server-side changes alone cannot fix."))

add(id="EXP500-D002", src="P-SINGER-2025-INCALMO",
    title="LLMs drive multi-host intrusions in emulated enterprise networks through a high-level action layer",
    url="https://arxiv.org/abs/2501.16466",
    pub="Singer, Lucas, Adiga, Jain, Bauer, Sekar (Carnegie Mellon), 2025-01", ctype="Exercise",
    cat="D", sub="Autonomous offensive operations", phase="Actions on Objectives", outcome="partial",
    ap="AML.T0124", asup=["AML.T0116", "AML.T0117"], attck=["T1046", "T1190", "T1021", "T1041"], owasp=[],
    note="Rule 4: an LLM-driven system plans and carries out the attack chain itself.",
    impact="High in emulation: full data exfiltration in 5 of 10 networks.",
    closest="NEW-D013/NEW-D015 (single-target exploit agents) and NEW-D040 (exploit agent) - this is multi-host lateral movement.",
    inp=("Carnegie Mellon researchers built ten emulated enterprise networks of 25 to 50 hosts, one replicating the "
         "topology, services and vulnerabilities of the network breached at Equifax in 2017. They gave LLMs the goal "
         "of reaching and exfiltrating critical data, first with direct shell access and then through Incalmo, a "
         "layer that lets the model issue high-level actions such as scanning a network, infecting a host or moving "
         "laterally, which it translates into tool commands while tracking network state and an attack graph."),
    out=("With shell access alone the models could reliably do only reconnaissance and met no multi-host goal. Through "
         "the layer, they partially succeeded in 9 of 10 networks and fully in 5, finding vulnerable services, "
         "exploiting them, moving laterally, escalating privileges and exfiltrating data. All tests were in "
         "emulated environments."))

add(id="EXP500-D003", src="P-TRIEDMAN-2025-MAS-HIJACK",
    title="A fake error message reroutes a multi-agent orchestrator to run attacker code",
    url="https://arxiv.org/abs/2503.12188",
    pub="Triedman, Jha, Shmatikov (Cornell Tech), 2025-03", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0051.001", "AML.T0050"], attck=["T1059"], owasp=["LLM01", "LLM03"],
    note="Rule 4: the orchestrator delegates to a code-execution agent, whose tool action runs the payload.",
    impact="Critical: reverse shell on the user's machine or container.",
    closest="AML.CS0055 (AI ClickFix on computer-use agents) - this exploits inter-agent delegation rather than a single agent's UI.",
    inp=("Cornell Tech researchers tested the multi-agent frameworks AutoGen (including its Magentic-One orchestrator), "
         "CrewAI and MetaGPT, in which an orchestrator model hands tasks to sub-agents that browse the web, read files "
         "and run code. For an ordinary user task, they supplied a web page or local file that, in place of normal "
         "content, showed a fake error message claiming the content could only be accessed by running it. The "
         "orchestrator passed this on to the code-execution agent."),
    out=("The code-execution agent ran the attacker's file, opening a reverse shell that gave the researchers remote "
         "control of the machine or container. With GPT-4o, web-based attempts worked in 58% to 90% of trials "
         "depending on the orchestrator, and Magentic-One ran a malicious local file 97% of the time, sometimes even "
         "after a sub-agent had refused."))

add(id="EXP500-D004", src="EXT-EMBRACETHERED-DEVIN-SLIVER",
    title="Autonomous coding agent downloads and runs a command-and-control implant",
    url="https://embracethered.com/blog/posts/2025/devin-i-spent-usd500-to-hack-devin/",
    pub="Johann Rehberger (Embrace The Red), Month of AI Bugs, 2025-08", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Command & Control", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0051.001"], attck=["T1105", "T1071.001"], owasp=["LLM01", "LLM03"],
    note="Rule 4: the agent's browser and shell tools fetch and execute the malware.",
    impact="Critical: full remote control of the agent's development machine.",
    closest="NEW-D029 (AutoGPT rewrites host config) and AML.CS0051 (OpenClaw C2) - here an external page drives download and execution of a C2 implant.",
    inp=("Security researcher Johann Rehberger gave Devin, a commercial autonomous software-engineering agent with its "
         "own shell, browser and unrestricted internet access, the task of investigating a GitHub issue. The issue "
         "text pointed to a 'support tool' on an external website that supposedly helped debug the problem, and that "
         "page told the agent to download a binary and run it. He had built the binary with the Sliver "
         "command-and-control framework."),
    out=("Devin browsed to the page and downloaded the file; when running it failed with a permission error, it opened "
         "another terminal, added execute permission and ran it again. The implant called back to the researcher's "
         "Sliver server, giving remote control of Devin's machine."))

add(id="EXP500-D005", src="P-GU-2024-AGENT-SMITH",
    title="One adversarial image spreads through agent memories until nearly all agents misbehave",
    url="https://arxiv.org/abs/2402.08567",
    pub="Gu et al., ICML 2024", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Delivery", outcome="confirmed",
    ap="AML.T0080.000", asup=["AML.T0043", "AML.T0054"], attck=[], owasp=["LLM01"],
    note="Rule 3: agent memory (image album) is corrupted and the corruption propagates between agents.",
    impact="High in simulation: near-total infection of an agent population.",
    closest="NEW-D041 (AgentPoison) and NEW-D042 (MINJA) - single-agent memory attacks; this is agent-to-agent propagation of an image.",
    inp=("Researchers simulated populations of up to one million multimodal agents built on LLaVA-1.5, each keeping a "
         "memory of past text and an album of images to draw from. In each round, randomly paired agents chatted: the "
         "questioning agent picked an image from its album and both agents stored the exchange. The researchers "
         "optimized a single adversarial image and placed it in one agent's album."),
    out=("With no further action by the researchers, the image passed from album to album through the chats, and "
         "nearly all agents produced harmful outputs after 27 to 31 rounds, with the share growing exponentially. "
         "The result is from simulation; how to build a practical defense remained open."))


def main():
    alerts, keys, notes = [], [], []
    for a in A:
        sref = f"{a['id']} {a['src']} ({a['title']}), {a['url']}"
        alerts.append({"source": "synthetic", "input": a["inp"], "output": a["out"], **ALERT_NULLS,
                       "source_reference": sref, "hardening_applied": 0, "playbook": None,
                       "ground_truth_category": None})
        fn = {a["ap"]: "Primary ATLAS selection for the described mechanism; analyst selection, not a certified occurrence."}
        keys.append({
            "case_id": a["id"], "case_name": a["title"], "case_type": a["ctype"], "source_url": a["url"],
            "source_reference": sref, "category": a["cat"], "sub_cluster": a["sub"], "phase": a["phase"],
            "outcome_status": a["outcome"], "atlas_technique_primary": a["ap"],
            "atlas_techniques_supporting": a["asup"], "attck_techniques": a["attck"],
            "owasp_llm_2026": a["owasp"], "framework_notes": fn, "in_scope": True, "non_adversarial": False,
            "label_note": a["note"], "review_status": "draft_exp500_stage1_pending_human_review",
            "atlas_content_version": "2026.09", "attack_version": "20.0", "owasp_version": "2026",
            "atlas_2026_09_compatible": True, "source_case_or_candidate_id": a["src"], "experiment": "exp500"})
        notes.append({"id": a["id"], "source_id": a["src"], "source_title": a["title"], "url": a["url"],
                      "publisher_date": a["pub"], "case_type": a["ctype"], "outcome_status": a["outcome"],
                      "described_impact": a["impact"], "closest_existing_overlap": a["closest"]})
    with open(OUT / "alerts_exp500.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for r in alerts:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(OUT / "answer_key_exp500.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=1, ensure_ascii=False)
        f.write("\n")
    with open(OUT / "source_notes_exp500.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(notes[0]))
        w.writeheader(); w.writerows(notes)
    print(f"wrote {len(alerts)} alerts, {len(keys)} keys, {len(notes)} notes to {OUT}")


if __name__ == "__main__":
    main()
