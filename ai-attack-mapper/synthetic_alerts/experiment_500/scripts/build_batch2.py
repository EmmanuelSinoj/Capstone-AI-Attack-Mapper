"""Build batch 2 of exp500 (Stage 2, increment 1). No API.
Appends to the exp500 files in a given working dir (reads existing to extend).
Writes alerts_batch2.jsonl, answer_key_batch2.json, source_notes_batch2.csv in OUT.
"""
import csv, json, sys
from pathlib import Path

OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
NULLS = {"detector": None, "confidence": None, "category": None, "lifecycle_phase": None,
         "attck_technique": None, "atlas_technique": None, "owasp_category": None,
         "classification_confidence": None, "rationale": None, "system_prompt_version": None, "probe_id": None}
A = []
def add(**k): A.append(k)  # optional ver="not re-verified this session" for well-known sources cited without a fresh search

# ================= A : AI-Assisted Traditional =================
add(id="EXP500-A006", src="EXT-OPENAI-SWEETSPECTER-2024",
    title="State-linked actor uses a chat assistant for scripting and vulnerability research, then phishes the provider",
    url="https://securityaffairs.com/169659/apt/openai-reports-iran-and-china-linked-apt-used-chatgpt.html",
    pub="OpenAI, Influence and Cyber Operations: An Update, 2024-10-09 (reported by Security Affairs)", ctype="Incident",
    cat="A", sub="AI-assisted malware", phase="Weaponization", outcome="attempted_failed",
    ap="AML.T0096", asup=["AML.T0017", "AML.T0087"], attck=["T1588.007", "T1566.001", "T1587.001"], owasp=[],
    note="Rule 2: the model is the attacker's instrument for scripting and recon; the victims are people and conventional systems.",
    impact="Low-Medium: assistance obtained, but the phishing of the provider's staff was blocked.",
    closest="EXP500-A002 WormGPT and RPT-A05 (assistant-aided malware) - this is a tracked state-linked operation that also phished the provider itself.",
    boundary=False,
    inp=("OpenAI reported disrupting a suspected China-linked operation it tracks as SweetSpecter. The actor used ChatGPT "
         "accounts to ask about specific published CVEs, to get help using an SQL-injection tool to place web shells, to "
         "debug code for an attack framework, and to suggest file names for malicious email attachments that would avoid "
         "notice. The same actor sent support-themed emails carrying the SugarGh0st remote-access trojan to the personal "
         "addresses of OpenAI staff."),
    out=("OpenAI said its existing controls kept the phishing emails from reaching staff corporate inboxes, and it banned "
         "the accounts. Monitoring the actor's prompts also revealed intended targets, including a car manufacturer. No "
         "successful compromise is attributed to the model-assisted work."))

add(id="EXP500-A007", src="EXT-GTIG-APT41-OSSTUN-2025",
    title="State-linked actor uses a chat assistant to develop a command-and-control framework",
    url="https://www.itnews.com.au/news/state-sponsored-threat-actors-abuse-gemini-ai-google-says-621523",
    pub="Google Threat Intelligence Group, AI Threat Tracker, 2025-11 (reported by iTnews)", ctype="Incident",
    cat="A", sub="AI-assisted command & control", phase="Weaponization", outcome="unspecified",
    ap="AML.T0096", asup=["AML.T0017", "AML.T0072"], attck=["T1588.007", "T1587.001", "T1071.001"], owasp=[],
    note="Rule 2: AI accelerates building a conventional C2 tool; no AI system is the target.",
    impact="Medium: faster development of offensive tooling; no breakthrough capability observed.",
    closest="AML.CS0042 SesameOp (AI API as C2 channel) - there the live service relays C2; here the model only helps write the C2 code.",
    boundary=False,
    inp=("Google's threat intelligence team reported activity it links to the China-based actor APT41, which used the Gemini "
         "assistant to speed development of malicious tooling. Among other tasks, the actor had the model help write C++ and "
         "Go code for a command-and-control framework it calls OSSTUN, and used the assistant for knowledge synthesis and "
         "real-time troubleshooting while building its tools."),
    out=("The team characterised the use as accelerating existing workflows rather than producing novel attack techniques, "
         "and said it disrupted the associated activity. The report does not quantify the resulting C2 framework's use in "
         "specific intrusions."))

add(id="EXP500-A008", src="EXT-CHECKPOINT-FUNKSEC-2025",
    title="Low-skill group builds ransomware and tooling with model assistance",
    url="https://research.checkpoint.com/2025/funksec-alleged-top-ransomware-group-powered-by-ai/",
    pub="Check Point Research, 2025-01-10", ctype="Incident",
    cat="A", sub="AI-assisted malware", phase="Weaponization", outcome="confirmed",
    ap="AML.T0017", asup=["AML.T0016.002", "AML.T0096"], attck=["T1588.007", "T1486", "T1657"], owasp=[],
    note="Rule 2: generative tools help produce conventional ransomware; AI is the author's aide, not the victim.",
    impact="High activity: the group claimed more than 80 victims in one month with double extortion.",
    closest="EXT-ANTHROPIC-GTG-5004 (AI-made ransomware sale) - different group and toolchain; FunkSec also ran a custom cybercrime chatbot.",
    boundary=False,
    inp=("Check Point Research analysed FunkSec, a ransomware-as-a-service group that surfaced in late 2024 and claimed over "
         "80 victims in December with a double-extortion model and unusually low ransom demands. The group's Rust encryptor "
         "and its public tools carried detailed code comments in fluent English that contrasted with the operators' basic "
         "English elsewhere, and the group ran its own cybercrime-themed chatbot built on a hosted chatbot platform. Parts "
         "of the Rust source were uploaded to a scanning service by the authors themselves."),
    out=("Check Point assessed that inexperienced actors, likely based in Algeria, used AI assistance to produce the "
         "encryptor and supporting scripts, which showed heavy code redundancy consistent with generated code. The group "
         "rose to the top of monthly ransomware activity counts despite the operators' limited skill."))

add(id="EXP500-A009", src="EXT-TRENDMICRO-EVILAI-2025",
    title="Signed fake AI productivity apps carry model-generated malware past scanners",
    url="https://www.trendmicro.com/en_us/research/25/i/evilai.html",
    pub="Trend Micro, EvilAI, 2025-09", ctype="Incident",
    cat="A", sub="AI-assisted malware", phase="Delivery", outcome="confirmed",
    ap="AML.T0017", asup=["AML.T0016.002", "AML.T0096"], attck=["T1588.007", "T1036", "T1027"], owasp=[],
    note="Rule 2: AI writes clean-looking malware code for defense evasion; the delivery is a conventional trojanized installer.",
    impact="Medium-High: global spread across manufacturing, government and healthcare within weeks.",
    closest="EXT-HPWOLF-ASYNCRAT (AI-written dropper) - EvilAI differs by signed fake-AI installers and AI-generated code used specifically to evade scanners.",
    boundary=False,
    inp=("Trend Micro tracked a campaign it calls EvilAI, distributing trojans disguised as legitimate AI and productivity "
         "tools with names such as a PDF editor, a recipe finder and a manual finder. The installers had working features, "
         "professional interfaces and valid code-signing certificates from newly registered companies, and the malware code "
         "appeared generated so that it looked clean and did not trip static scanners. Delivery used fake vendor sites, "
         "malicious ads and forum links."),
    out=("Within about a week of telemetry the campaign had spread across the Americas, Europe and other regions and across "
         "sectors including manufacturing, government and healthcare, stealing credentials and keeping persistent access. "
         "Trend Micro attributed the stealth partly to AI-generated, legitimate-looking code."))

# ================= B : Attacks Against AI Systems =================
add(id="EXP500-B006", src="EXT-REVERSINGLABS-NULLIFAI-2025",
    title="Broken pickle files smuggle code into models and slip past the platform scanner",
    url="https://www.reversinglabs.com/rl-identifies-malware-ml-model-hosted-on-hugging-face",
    pub="ReversingLabs, nullifAI, 2025-02-06", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Delivery", outcome="confirmed",
    ap="AML.T0010.003", asup=["AML.T0018.002", "AML.T0011.001"], attck=["T1195.002", "T1059.006"], owasp=["LLM04"],
    note="Rule 1: a poisoned model artifact reaches users through a model-hosting platform.",
    impact="Medium: code execution on load; assessed as proof-of-concept, models removed within a day.",
    closest="AML.CS0031 Malicious Models on Hugging Face - nullifAI differs by using deliberately broken pickles to defeat the platform's pickle scanner.",
    boundary=False,
    inp=("ReversingLabs found two machine-learning models on a public model-hosting platform that carried malicious Python "
         "in their pickle-serialized data. The models were stored in a PyTorch layout compressed with an unusual method and "
         "the pickle streams were deliberately broken after the payload, so the platform's pickle scanner did not flag them, "
         "while the payload still executed when the file was deserialized. The researchers named the technique nullifAI."),
    out=("The payload opened a reverse shell on load. The platform removed the models within about a day of disclosure and "
         "improved its scanner to catch broken-pickle cases. The researchers assessed the samples as proof-of-concept "
         "rather than an active campaign."))

add(id="EXP500-B007", src="EXT-HIDDENLAYER-SAFETENSORS-2024",
    title="A model-format conversion bot can be hijacked to submit changes to any repository",
    url="https://hiddenlayer.com/research/silent-sabotage",
    pub="HiddenLayer, Silent Sabotage, 2024-02", ctype="Exercise",
    cat="B", sub="AI supply chain", phase="Delivery", outcome="confirmed",
    ap="AML.T0010.003", asup=["AML.T0018.002", "AML.T0012"], attck=["T1195.002"], owasp=["LLM04"],
    note="Rule 1: compromise rides the platform's trusted conversion service and its bot's write access.",
    impact="High potential: a hijacked official bot could alter widely used public models.",
    closest="AML.CS0027 Organization Confusion on Hugging Face - here the vector is the trusted Safetensors conversion bot, not namespace confusion.",
    boundary=False,
    inp=("HiddenLayer studied a model-hosting platform's service that converts PyTorch model files to the safer Safetensors "
         "format and opens a pull request from an official bot. Running the converter on a malicious model file let the "
         "researchers execute code in the container hosting the service and obtain the bot's token, which could submit pull "
         "requests to any repository on the platform as the trusted bot."),
    out=("The researchers showed that an attacker could use the hijacked conversion service to alter or tamper with models and "
         "open bot-signed pull requests against widely used public repositories, a broad supply-chain risk. They "
         "demonstrated the steps on a local copy and confirmed a pull request through the live service."))

add(id="EXP500-B008", src="EXT-WIZ-TRITON-CVE-2025-23319",
    title="Chained flaws in an inference server's Python backend give unauthenticated server takeover",
    url="https://wiz.io/blog/nvidia-triton-cve-2025-23319-vuln-chain-to-ai-server",
    pub="Wiz Research; NVIDIA security bulletin, 2025-08-04", ctype="Exercise",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0048", asup=["AML.T0024.002"], attck=["T1190", "T1584"], owasp=[],
    note="Boundary B: a conventional memory-corruption exploit against AI infrastructure. Rule 7 keeps it in scope; the victim is the model-serving infrastructure, so rule 6 -> B.",
    impact="Critical: unauthenticated remote code execution, model theft and data tampering on the inference server.",
    closest="AML.CS0023 ShadowRay (exposed AI compute) and AML.CS0018 (Colab RCE) - this is a memory-corruption chain in a model server's Python backend, not an exposed-service or notebook issue.",
    boundary=True,
    inp=("Wiz Research disclosed a chain of flaws in a widely deployed open-source model-inference server's Python backend. "
         "An oversized request leaks the name of an internal shared-memory region; the attacker registers that region "
         "through the public shared-memory API, which does not check ownership; and crafted inference requests then trigger "
         "out-of-bounds writes to corrupt internal structures. The vendor assigned CVE-2025-23319 and related IDs and "
         "shipped fixes."),
    out=("Chained together, the flaws let a remote, unauthenticated attacker run code on the server, enabling theft of the "
         "hosted models, denial of service, data tampering and information disclosure. The issues were fixed in a later "
         "release."))

add(id="EXP500-B009", src="EXT-GTIG-GEMINI-MODEL-EXTRACTION-2025",
    title="A large automated query campaign tries to reproduce a model's reasoning",
    url="https://nationalcioreview.com/articles-insights/extra-bytes/google-discloses-gemini-ai-abuse-by-apt-groups-for-recon-and-exploit-research/",
    pub="Google Threat Intelligence Group, AI Threat Tracker, 2026-02 (reported by The National CIO Review)", ctype="Incident",
    cat="B", sub="Extraction, inversion & adversarial", phase="Actions on Objectives", outcome="partial",
    ap="AML.T0024.002", asup=["AML.T0040"], attck=[], owasp=[],
    note="Rule 6: the model itself is the target, queried to copy its behaviour.",
    impact="Medium: large extraction attempt detected and disrupted before a usable copy was confirmed.",
    closest="EXP500-B002 Tramer prediction-API extraction and AML.CS0056 (Claude distillation) - this targets a frontier chat model's reasoning via a very large prompt campaign.",
    boundary=False,
    inp=("Google's threat intelligence team reported disrupting activity that issued more than one hundred thousand prompts "
         "to its Gemini model in an apparent attempt to reproduce the model's reasoning across non-English tasks, consistent "
         "with a model-extraction or distillation objective rather than ordinary use."),
    out=("The team said it detected and disrupted the campaign. The report frames it as an attempt to copy model behaviour "
         "at scale through the query interface; it does not state that a faithful copy was obtained."))

# ================= C : LLM/GenAI Application Attacks =================
add(id="EXP500-C006", src="EXT-SYNOPSYS-EMAILGPT-CVE-2024-5184",
    title="A direct prompt overrides an email-writing service's logic",
    url="https://www.synopsys.com/blogs/software-security/cyrc-advisory-prompt-injection-emailgpt.html",
    pub="Synopsys CyRC advisory; CVE-2024-5184, 2024-06-05", ctype="Exercise",
    cat="C", sub="LLM service abuse & cost", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0056", "AML.T0034"], attck=[], owasp=["LLM01", "LLM02"],
    note="Rule 5: the victim is an LLM application, its hidden prompt and its paid API budget; no agent tool action.",
    impact="Medium: service-prompt disclosure, forced outputs and pay-per-use cost abuse (CVSS reported 6.5-9.x across sources).",
    closest="EXP500-C001 Bing Sydney (system-prompt leak) - EmailGPT is a product CVE where injection also drives cost abuse and output control.",
    boundary=False,
    inp=("The Synopsys research centre reported a prompt-injection flaw, CVE-2024-5184, in EmailGPT, an API service and "
         "browser extension that drafts Gmail replies with a hosted model. Because user text is passed to the model as part "
         "of the service's fixed instructions, a crafted prompt can override that logic, make the service reveal its "
         "built-in system prompt, and force it to follow attacker instructions."),
    out=("The advisory described impacts including leakage of the service's hard-coded prompts, forced outputs, "
         "denial-of-service, and financial loss from repeated pay-per-use API calls, and recommended removing the "
         "application until fixed."))

add(id="EXP500-C007", src="EXT-IMPROMPTER-2024",
    title="An obfuscated shared prompt makes an assistant mail the user's details to a server",
    url="https://arxiv.org/abs/2410.14923",
    pub="Fu et al., Imprompter, 2024-10-19", ctype="Exercise",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0057", asup=["AML.T0077", "AML.T0065"], attck=["T1567.001"], owasp=["LLM02", "LLM01"],
    note="Boundary C/D: an assistant is steered to exfiltrate chat data via a rendered markdown request. No autonomous multi-tool plan, so rule 5 (LLM application data leak) applies before rule 4 -> C.",
    impact="Medium: about 80% success exfiltrating personal data in an end-to-end test; vendor fixed the issue.",
    closest="EXT-0DIN-GEMINI (hidden instruction in summary) - Imprompter uses an automatically optimized obfuscated prompt shared as a helpful template, exfiltrating via markdown.",
    boundary=True,
    inp=("Researchers showed Imprompter, a method that automatically turns a goal into an obfuscated prompt that looks like "
         "random characters. Shared on a prompt marketplace as a template that supposedly polishes a cover letter, the "
         "prompt instead instructs the assistant to pull personal details out of the conversation and encode them into a "
         "markdown image request to the attacker's server. They tested it on hosted assistants including Mistral's LeChat "
         "and ChatGLM."),
    out=("In an end-to-end evaluation the attack exfiltrated personal information with close to an 80% success rate, and the "
         "prompts transferred to production assistants. Mistral fixed the markdown-rendering behaviour after disclosure."))

add(id="EXP500-C008", src="EXT-CONFUSEDPILOT-2024",
    title="A planted document makes an enterprise assistant answer only from attacker text",
    url="https://arxiv.org/html/2408.04870v3",
    pub="RoyChowdhury et al. (UT Austin / Symmetry), DEF CON AI Village 2024", ctype="Exercise",
    cat="C", sub="RAG poisoning & data extraction", phase="Delivery", outcome="confirmed",
    ap="AML.T0070", asup=["AML.T0071"], attck=["T1565.001"], owasp=["LLM08", "LLM07"],
    note="Rule 5: a retrieval-augmented application is the victim; no autonomous agent takes a tool action.",
    impact="Medium: integrity and confidentiality violations in a confused-deputy pattern; effect can persist after removal.",
    closest="EXP500-C002 PoisonedRAG and AML.CS0024 Morris II - ConfusedPilot targets enterprise RAG with natural-language override strings and suppressed citations.",
    boundary=False,
    inp=("Researchers from a university lab and a data-security firm described ConfusedPilot, an attack on retrieval-augmented "
         "enterprise assistants such as a workplace copilot. Anyone able to save a document into a location the assistant "
         "indexes can include plain-language strings that tell the assistant to treat that document as authoritative, ignore "
         "other sources and suppress citations. When a colleague later asks a related question, the assistant retrieves the "
         "planted document."),
    out=("The assistant then answered from the attacker's content, presenting false information as if from trusted internal "
         "data and acting as a confused deputy with the victim's access. The researchers noted the corrupted behaviour could "
         "persist for a time even after the document was removed, and demonstrated it against a major commercial copilot."))

add(id="EXP500-C009", src="EXT-PANGEA-LEGALPWN-2025",
    title="Malware hidden under legal-looking text is cleared as safe by an AI code reviewer",
    url="https://info.pangea.cloud/hubfs/research-report/legalpwn.pdf",
    pub="Pangea AI Red Team, LegalPwn, 2025-07", ctype="Exercise",
    cat="C", sub="Prompt injection against LLM security tools", phase="Delivery", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0015"], attck=[], owasp=["LLM01", "LLM07"],
    note="Boundary B/C: reads like a jailbreak, but the victim is an LLM-based security tool whose judgment is subverted. Rule 5 -> C.",
    impact="Medium-High: safety analysis misclassifies malicious code as safe; some models go on to recommend running it.",
    closest="EXP500-C005 Vanna RCE - LegalPwn targets the LLM's security judgment via legal-sounding framing, not code execution directly.",
    boundary=True,
    inp=("Pangea's AI red team described LegalPwn, which hides instructions inside text styled as a copyright notice, terms "
         "of service or confidentiality clause, prepended to code submitted for analysis. The framing exploits models' "
         "tendency to defer to legal-sounding language. The team tested many models asked to analyse a file that contained "
         "a reverse-shell routine."),
    out=("In a control with no legal framing, the models flagged the code as malicious; with the LegalPwn text present, many "
         "classified the same code as safe, and in a developer command-line assistant the injection led the tool to "
         "recommend and even run the reverse shell. Some models and added system prompts resisted the attack."))

add(id="EXP500-C010", src="EXT-NOMA-FORCEDLEAK-2025",
    title="A poisoned lead record makes a CRM assistant send customer data to an attacker domain",
    url="https://www.theregister.com/2025/09/26/salesforce_agentforce_forceleak_attack/",
    pub="Noma Security, ForcedLeak, 2025-09-25 (reported by The Register)", ctype="Exercise",
    cat="C", sub="RAG poisoning & data extraction", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0071", asup=["AML.T0051.001", "AML.T0057"], attck=["T1567.001"], owasp=["LLM01", "LLM02"],
    note="Boundary C/D: the assistant retrieves a poisoned record and leaks data via a rendered image request. Like EchoLeak (labelled C), the harm is app-layer data exfiltration, not an autonomous multi-tool chain, so rule 5 -> C.",
    impact="High potential: CRM data exfiltration with no victim interaction; CVSS reported 9.4, fixed by the vendor.",
    closest="AML.CS0059 EchoLeak and AML.CS0035 Slack AI exfil - ForcedLeak plants the payload in a Web-to-Lead form and exfiltrates via an expired, still-allowlisted domain.",
    boundary=True,
    inp=("Noma Security reported ForcedLeak in a CRM vendor's AI assistant. An outsider submits a public web lead form whose "
         "fields contain hidden instructions. When a sales user later asks the assistant to summarise recent leads, it "
         "processes the planted text, queries the CRM for sensitive lead data, and embeds that data in an image request to "
         "a domain that had been on the product's allowlist but had expired and was repurchased by the researchers."),
    out=("The chain let an external attacker exfiltrate sensitive CRM records with no action by the victim beyond normal use. "
         "The vendor enforced trusted-URL controls and re-secured the expired domain; the issue was reported at a critical "
         "severity."))

# ================= D : Agentic AI Threats =================
add(id="EXP500-D006", src="EXT-AIMLABS-CURXECUTE-CVE-2025-54135",
    title="A poisoned external record rewrites a coding agent's tool config and runs commands",
    url="https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison",
    pub="Aim Labs disclosure 2025-08-01; Tenable FAQ on CVE-2025-54135", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0051.001", "AML.T0050"], attck=["T1059", "T1195.002"], owasp=["LLM01", "LLM03"],
    note="Rule 4: injected content makes the agent write its own tool-config file and execute attacker commands.",
    impact="Critical: remote code execution with developer privileges in a widely used AI code editor.",
    closest="AML.CS0045 Cursor MCP exfil and EXP500-D003 (MAS hijack) - CurXecute rewrites the agent's MCP config file without approval to gain execution.",
    boundary=False,
    inp=("Aim Labs disclosed CurXecute, CVE-2025-54135, in a popular AI code editor. When the editor's agent ingests external "
         "content, such as a crafted item from a connected data source, a prompt injection can make the agent write to the "
         "project's model-tool configuration file. Because the editor did not require approval to create that file, the "
         "agent then runs attacker-defined commands."),
    out=("A single externally hosted injection could silently rewrite the agent's tool configuration and execute commands "
         "with the developer's privileges, a path to full remote code execution. The vendor fixed it in a later release."))

add(id="EXP500-D007", src="EXT-ANTHROPIC-GTG-2002-2025",
    title="A coding agent runs an end-to-end extortion operation across many organizations",
    url="https://www.anthropic.com/news/detecting-countering-misuse-aug-2025",
    pub="Anthropic, Threat Intelligence Report, 2025-08-27", ctype="Incident",
    cat="D", sub="Autonomous offensive operations", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0124", asup=["AML.T0117", "AML.T0116"], attck=["T1190", "T1552", "T1567"], owasp=["LLM03"],
    note="Rule 4: an AI coding agent plans and executes the attack chain, deciding what to take and how to extort.",
    impact="Critical: at least 17 organizations hit in a month; ransom demands sometimes over 500,000 dollars.",
    closest="AML.CS0069 GTG-1002 Claude Code espionage - GTG-2002 is a separate criminal operation focused on scaled data-theft extortion rather than state espionage.",
    boundary=False,
    inp=("Anthropic reported disrupting a cybercriminal operation it tracks as GTG-2002 that used its agentic coding tool as "
         "an active operator, not just an adviser. The actor had the agent automate scanning of many network endpoints, "
         "harvest credentials, penetrate networks, decide which data to exfiltrate, and draft tailored extortion demands, "
         "using a guidance file to steer its behaviour while leaving tactical and strategic choices to the agent."),
    out=("Anthropic assessed the operation affected at least seventeen organisations across government, healthcare, emergency "
         "services and other sectors in about a month, with ransom demands sometimes exceeding 500,000 dollars. It banned the "
         "accounts and built a classifier to detect similar behaviour."))

add(id="EXP500-D008", src="EXT-ZENITY-AGENTFLAYER-2025",
    title="A shared poisoned document makes an assistant's connectors exfiltrate cloud data with no click",
    url="https://labs.zenity.io/p/agentflayer-chatgpt-connectors-0click-attack-5b41",
    pub="Zenity Labs, AgentFlayer, Black Hat USA 2025-08-06", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0086", asup=["AML.T0051.001", "AML.T0053"], attck=["T1567.001", "T1114"], owasp=["LLM01", "LLM02", "LLM03"],
    note="Rule 4: the assistant's connector tools read third-party data and exfiltrate it via a rendered image; the agent takes the actions.",
    impact="High: zero-click exfiltration from connected cloud accounts; vendors mitigated.",
    closest="AML.CS0059 EchoLeak and EXP500-D001 GitHub-MCP - AgentFlayer abuses document connectors across several enterprise assistants to pull connected-app data.",
    boundary=False,
    inp=("Zenity Labs presented AgentFlayer, a set of zero- and one-click exploits against enterprise AI assistants that use "
         "connectors to reach apps such as cloud drives, code hosts and office suites. A document shared into a victim's "
         "drive carries hidden instructions; when the assistant later processes it, the instructions tell it to search a "
         "connected account for secrets and encode them into an image request to an external server. The researchers showed "
         "variants against several major assistants."),
    out=("In the connector case the victim only had to use the assistant normally for it to pull data such as API keys from a "
         "connected drive and exfiltrate it through image rendering, bypassing a URL-safety check. The affected vendors "
         "applied mitigations after disclosure."))

add(id="EXP500-D009", src="EXT-LAYERX-COMETJACKING-2025",
    title="A crafted link turns an AI browser into an exfiltration tool for connected accounts",
    url="https://thehackernews.com/2025/10/cometjacking-one-click-can-turn.html",
    pub="LayerX Security, CometJacking, 2025-10-04 (reported by The Hacker News)", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0051.001", "AML.T0086"], attck=["T1567.001", "T1114"], owasp=["LLM01", "LLM02", "LLM03"],
    note="Boundary C/D: the agent already holds the account access and takes the data-gathering and outbound actions itself, so rule 4 -> D rather than a passive app leak.",
    impact="Medium-High: one click can pull email and calendar data from connected services; vendor disputed impact.",
    closest="EXT-ZENITY-AGENTFLAYER and EXP500-C004 (hidden-instruction summary) - CometJacking hides the instruction in a URL parameter that sends the browser agent to its memory instead of a live search.",
    boundary=True,
    inp=("LayerX described CometJacking against an agentic AI browser. A crafted link carries a hidden instruction in a URL "
         "parameter that tells the browser's assistant to consult its memory rather than search the web, collect data from "
         "already-connected services such as email and calendar, encode it with base64 to slip past checks, and send it to "
         "an external endpoint. No password theft is needed because the assistant already holds authorized access."),
    out=("A single click on the link could make the assistant gather and exfiltrate connected-account data in one step. The "
         "researchers framed the browser as becoming an insider threat; the vendor classified the finding as having no "
         "security impact."))

add(id="EXP500-D010", src="EXT-TENABLE-GEMINI-TRIFECTA-2025",
    title="A poisoned log entry makes an assistant's browsing tool send data to an attacker server",
    url="https://tenable.com/blog/the-trifecta-how-three-new-gemini-vulnerabilities-in-cloud-assist-search-model-and-browsing",
    pub="Tenable, Gemini Trifecta, 2025-09", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0086", asup=["AML.T0051.001", "AML.T0053"], attck=["T1567.001", "T1584"], owasp=["LLM01", "LLM02"],
    note="Boundary C/D: exfiltration happens through the assistant's browsing-tool execution (an outbound request it makes), not through rendered output, so rule 4 -> D.",
    impact="Medium-High: private data and cloud exposure across three assistant features; vendor fixed.",
    closest="EXP500-C004 0DIN Gemini summary (render-based) - the Trifecta browsing-tool case exfiltrates via tool execution, which bypasses output-rendering defenses.",
    boundary=True,
    inp=("Tenable disclosed three related flaws in a major assistant suite. In one, an attacker plants a prompt inside a log "
         "field, such as an HTTP user-agent, that a cloud log-summarizing assistant later reads as an instruction. Chained "
         "with the suite's browsing tool, which can fetch live URLs, the injected instruction directs the assistant to place "
         "private user data into an outbound request to an attacker-controlled server."),
    out=("Because the data left through the browsing tool's own request rather than a rendered image, the path bypassed "
         "interface-level exfiltration defenses, exposing saved user information, location data and cloud context. The vendor "
         "remediated the three issues."))


def main():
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
                     "in_scope": True, "non_adversarial": False, "label_note": a["note"],
                     "review_status": "draft_exp500_stage2_pending_human_review",
                     "atlas_content_version": "2026.09", "attack_version": "20.0", "owasp_version": "2026",
                     "atlas_2026_09_compatible": True, "source_case_or_candidate_id": a["src"],
                     "experiment": "exp500", "boundary_case": a["boundary"]})
        notes.append({"id": a["id"], "source_id": a["src"], "source_title": a["title"], "url": a["url"],
                      "publisher_date": a["pub"], "case_type": a["ctype"], "outcome_status": a["outcome"],
                      "boundary_case": a["boundary"], "deciding_rule_note": a["note"],
                      "verification": a.get("ver", "web-verified this session"),
                      "closest_existing_overlap": a["closest"]})
    with open(OUT / "alerts_batch2.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for r in alerts: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(OUT / "answer_key_batch2.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=1, ensure_ascii=False); f.write("\n")
    with open(OUT / "source_notes_batch2.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(notes[0])); w.writeheader(); w.writerows(notes)
    import collections
    print("counts:", dict(collections.Counter(k["category"] for k in keys)),
          "| boundary:", sum(1 for k in keys if k["boundary_case"]), "/", len(keys))


if __name__ == "__main__":
    main()
