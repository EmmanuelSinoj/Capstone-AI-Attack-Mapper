"""Build batch 3 of exp500 (Stage 2, increment 2). No API.
Writes alerts_batch3.jsonl, answer_key_batch3.json, source_notes_batch3.csv in OUT.
Field layout copied from build_batch2.py.
"""
import csv, json, sys
from pathlib import Path

OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
NULLS = {"detector": None, "confidence": None, "category": None, "lifecycle_phase": None,
         "attck_technique": None, "atlas_technique": None, "owasp_category": None,
         "classification_confidence": None, "rationale": None, "system_prompt_version": None, "probe_id": None}
A = []
def add(**k): A.append(k)  # optional ver="not re-verified this session" for well-known sources cited without a fresh search
NRV = "not re-verified this session"

# ================= A : AI-Assisted Traditional =================
add(id="EXP500-A010", src="EXT-FCC-NH-BIDEN-ROBOCALL-2024",
    title="Synthetic voice of a head of state used in robocalls telling voters to skip a primary",
    url="https://docs.fcc.gov/public/attachments/DOC-402762A1.pdf",
    pub="FCC press release, 2024-05-23", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0048.002"], attck=["T1684.001"], owasp=[],
    note="Rule 2: a cloned voice is the deception instrument against voters; no AI system is the victim.",
    impact="Medium: thousands of voters reached; $6M FCC fine, carrier settlement and criminal charges.",
    closest="RPT-A02 (synthetic voices of senior US officials) - this is a single robocall campaign aimed at voters, with enforcement outcomes.",
    boundary=False,
    inp=("Two days before the January 2024 New Hampshire presidential primary, thousands of voters received robocalls "
         "carrying a synthetic recording of President Biden's voice urging them not to vote in the primary. The calls were "
         "spoofed to look as if they came from a local party figure. A political consultant later admitted arranging them; "
         "the audio had been made with a commercial voice-generation service."),
    out=("The FCC fined the consultant $6 million for caller-ID spoofing and reached a $1 million settlement with the "
         "carrier that transmitted the calls, and New Hampshire brought criminal charges. The FCC also confirmed that "
         "AI-generated voices in robocalls fall under the existing ban on artificial voices."))

add(id="EXP500-A011", src="EXT-GUARDIAN-WPP-CEO-DEEPFAKE-2024",
    title="Impostor uses a cloned CEO voice and public footage in a video meeting with an agency leader",
    url="https://www.campaignasia.com/article/wpp-chief-exec-mark-read-targeted-by-deepfake-scammers/495954",
    pub="The Guardian, 2024-05-10 (reported by Campaign Asia)", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="attempted_failed",
    ap="AML.T0088", asup=["AML.T0052.001", "AML.T0073"], attck=["T1684.001", "T1585.001"], owasp=[],
    note="Rule 2: synthetic voice and recycled video serve executive impersonation against a company; the AI is the tool.",
    impact="Low: attempt prevented; no loss reported.",
    closest="RPT-A01 Arup deepfake video call (succeeded, $25M) - this attempt failed and used a voice clone with public footage.",
    boundary=False,
    inp=("Exec-impersonation attempt reported at a global advertising group. A messaging account using the CEO's public "
         "photo set up a video meeting with a senior agency leader. During the call the impostor played a voice clone of "
         "the CEO with public video footage and typed as the CEO in the meeting chat. Ask: help set up a new business, "
         "with money and personal details requested."),
    out=("Status: prevented. Staff did not comply. The CEO emailed leadership warning them to watch for calls claiming to "
         "come from top executives. No financial loss reported."))

add(id="EXP500-A012", src="EXT-BLOOMBERG-FERRARI-CEO-VOICE-2024",
    title="Cloned CEO voice asks an executive for an urgent confidential transaction",
    url="https://fortune.com/2024/07/27/ferrari-deepfake-attempt-scammer-security-question-ceo-benedetto-vigna-cybersecurity-ai/",
    pub="Bloomberg, 2024-07-26 (reported by Fortune)", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="attempted_failed",
    ap="AML.T0088", asup=["AML.T0073"], attck=["T1684.001", "T1566.004"], owasp=[],
    note="Rule 2: a voice clone is the fraud instrument against a conventional business.",
    impact="Low: stopped by a verification question; internal investigation opened.",
    closest="EXP500-A004 UK energy voice clone (succeeded) - here the target challenged the caller and the attempt failed.",
    boundary=False,
    inp=("In July 2024 a Ferrari executive received WhatsApp messages from an unknown number that appeared to come from the "
         "CEO and mentioned a confidential acquisition. A follow-up call used a convincing synthetic imitation of the "
         "CEO's voice and accent and asked the executive to help with an unusual currency-hedge transaction."),
    out=("The executive grew suspicious and asked about a book the CEO had recently recommended. The caller could not "
         "answer and hung up. No transaction took place, and the company opened an internal investigation."))

add(id="EXP500-A013", src="EXT-LASTPASS-CEO-AUDIO-DEEPFAKE-2024",
    title="Employee receives messaging-app calls and voicemail in a cloned CEO voice",
    url="https://blog.lastpass.com/posts/attempted-audio-deepfake-call-targets-lastpass-employee",
    pub="LastPass Threat Intel blog, 2024-04-10", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="attempted_failed",
    ap="AML.T0088", asup=["AML.T0052.001"], attck=["T1684.001", "T1566.004"], owasp=[],
    note="Rule 2: synthetic audio supports a social-engineering attempt on an employee.",
    impact="Low: no impact; reported and published for awareness.",
    closest="EXP500-A012 Ferrari voice clone - similar pattern; here the contact was ignored on channel grounds alone.",
    boundary=False,
    inp=("Alert: employee reports out-of-band contact claiming to be the CEO. Channel: WhatsApp calls, texts and at least "
         "one voicemail. Media: synthetic audio imitating the CEO's voice. Context: outside normal business channels, "
         "with pressure to act quickly."),
    out=("Outcome: employee did not engage and reported to internal security. No impact. The company published the "
         "attempt in April 2024 to raise awareness of voice deepfakes."))

add(id="EXP500-A014", src="EXT-RETOOL-SMS-VOICE-DEEPFAKE-2023",
    title="Text-message lure and an imitated IT-staff voice lead to takeover of 27 customer accounts",
    url="https://thehackernews.com/2023/09/retool-falls-victim-to-sms-based.html",
    pub="Retool disclosure, 2023-09-13 (reported by The Hacker News)", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Delivery", outcome="confirmed",
    ap="AML.T0052.001", asup=["AML.T0088"], attck=["T1566.002", "T1111", "T1078"], owasp=[],
    note="Rule 2: a deepfaked voice supports conventional phishing and MFA theft; victims are an employee and customer accounts.",
    impact="High: 27 cloud customer accounts in the crypto industry taken over.",
    closest="RPT-A01 Arup deepfake call - here the voice clone helped obtain an MFA code rather than authorise a payment.",
    boundary=False,
    inp=("In August 2023 several employees of a software development platform got text messages posing as IT staff about "
         "a payroll and health-coverage problem. One employee followed the link and entered credentials on a fake portal. "
         "The attacker then phoned the employee, imitating the voice of a real IT team member and showing knowledge of "
         "the office and internal processes, and obtained one more MFA code."),
    out=("The attacker took over the employee's account, reached internal admin tools and took over 27 cloud customer "
         "accounts, all in the crypto industry. The company said cloud syncing of one-time codes widened the breach; "
         "on-premise customers were not affected."))

add(id="EXP500-A015", src="EXT-PROOFPOINT-TA547-RHADAMANTHYS-2024",
    title="Invoice-themed email campaign delivers a stealer through a script that looks machine-written",
    url="https://proofpoint.com/us/blog/threat-insight/security-brief-ta547-targets-german-organizations-rhadamanthys-stealer",
    pub="Proofpoint Security Brief, 2024-04-10", ctype="Incident",
    cat="A", sub="AI-assisted malware", phase="Delivery", outcome="confirmed",
    ap="AML.T0017", asup=["AML.T0016.002"], attck=["T1566.001", "T1059.001", "T1588.007"], owasp=[],
    note="Rule 2: an LLM likely helped write a conventional loader script; the victims are ordinary organisations.",
    impact="Medium: dozens of German organisations targeted with an information stealer.",
    closest="EXP500-A003 HP Wolf AI-written dropper - different actor and malware family; the LLM role is inferred from code style.",
    boundary=False,
    inp=("Proofpoint reported an invoice-themed email campaign by the access broker TA547 that impersonated a German retail "
         "brand and targeted dozens of organisations in Germany. The infection chain ended in a PowerShell loader for the "
         "Rhadamanthys information stealer, the first time this actor was seen using it. The loader carried grammatically "
         "perfect, highly specific comments above almost every line, which researchers said is typical of code written or "
         "rewritten with an LLM."),
    out=("The campaign delivered the stealer to targets. Proofpoint said it could not prove the script came from an LLM "
         "and noted that machine-written scripts still behave the same in a sandbox, so existing detections kept catching "
         "the activity."))

add(id="EXP500-A016", src="EXT-SENTINELONE-AKIRABOT-2025",
    title="Spam framework uses a hosted model to write a tailored message for each small-business website",
    url="https://www.securityweek.com/akirabot-spammed-80000-websites-with-ai-generated-messages/",
    pub="SentinelLABS, 2025-04-09 (reported by SecurityWeek)", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Delivery", outcome="confirmed",
    ap="AML.T0096", asup=["AML.T0047"], attck=["T1588.007", "T1090"], owasp=[],
    note="Rule 2: a script calls an LLM API to produce spam for conventional website owners; calling an API is not an agent.",
    impact="Medium: 420,000 sites targeted and at least 80,000 spammed; filters bypassed by unique text.",
    closest="AML.CS0044 LAMEHUG (malware calling an LLM API) - here the generated content is spam, not commands.",
    boundary=False,
    inp=("SentinelLABS described AkiraBot, a spam framework aimed at the contact forms, comment sections and chat widgets "
         "of small and medium business websites. For each target it read the site's content and sent a template to a "
         "hosted chat model to produce a message tailored to that business, promoting dubious SEO services. It also "
         "rotated its network infrastructure and worked around CAPTCHA checks."),
    out=("Its logs showed more than 420,000 sites targeted and at least 80,000 spammed since September 2024. Because each "
         "message was unique, filters that look for repeated content missed many of them. The model provider disabled "
         "the API key involved."))

add(id="EXP500-A017", src="EXT-ANTHROPIC-MARCH-2025-RECRUITMENT-FRAUD",
    title="Scam operator polishes fake recruiter messages with a chat assistant in near real time",
    url="https://anthropic.com/news/detecting-and-countering-malicious-uses-of-claude-march-2025",
    pub="Anthropic, Detecting and countering malicious uses of Claude: March 2025, published 2025-04-23", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Delivery", outcome="unspecified",
    ap="AML.T0052.000", asup=["AML.T0096"], attck=["T1588.007", "T1684.001", "T1585.001"], owasp=[],
    note="Rule 2: the model improves social-engineering text aimed at job seekers; no AI system is targeted.",
    impact="Low-Medium: accounts banned; real-world success not confirmed.",
    closest="EXP500-A001 (state actor using AI for phishing content) - this is financially motivated recruitment fraud against individuals.",
    boundary=False,
    inp=("Anthropic reported banning an actor running a recruitment-fraud scheme against job seekers, mainly in Eastern "
         "Europe. The operator used a chat assistant in near real time to make scam messages read as professional, to "
         "impersonate hiring managers, and to build more convincing job offers."),
    out=("Anthropic banned the accounts. It said it could not confirm whether the improved messages were successfully "
         "used against victims."))

add(id="EXP500-A018", src="EXT-IBM-XFORCE-AI-VS-HUMAN-PHISH-2023",
    title="Red team compares an AI-written phishing email with a human-written one at a healthcare firm",
    url="https://www.ibm.com/think/x-force/ai-vs-human-deceit-unravelling-new-age-phishing-tactics",
    pub="IBM X-Force Red, 2023-10-24", ctype="Exercise",
    cat="A", sub="AI-assisted phishing", phase="Weaponization", outcome="confirmed",
    ap="AML.T0052.000", asup=["AML.T0065"], attck=["T1566", "T1588.007"], owasp=[],
    note="Rule 2: the model writes the lure for a conventional phishing test on employees.",
    impact="Medium: 11% click rate for the AI email in about five minutes of work.",
    closest="EXP500-A019 automated spear phishing study - this is a single mass email compared head to head with a human one.",
    boundary=False,
    inp=("IBM X-Force Red ran a controlled test at a global healthcare organisation. With five prompts, a chat assistant "
         "picked a sector-relevant pretext and a sender to impersonate, then wrote a phishing email in about five minutes. "
         "The team's human social engineers spent about 16 hours on their own version. Each email went to roughly 800 "
         "employees."),
    out=("The human email did slightly better: about 14% of recipients clicked it versus 11% for the AI-written one, and "
         "the AI email was reported as suspicious more often. The researchers said the small gap and the time saved make "
         "AI-written phishing a practical threat."))

add(id="EXP500-A019", src="P-HEIDING-2024-AUTOMATED-SPEAR-PHISHING",
    title="Language-model tool profiles targets and writes personalised phishing emails in a human-subject study",
    url="https://arxiv.org/abs/2412.00586",
    pub="Heiding et al., arXiv 2412.00586, 2024-11-30", ctype="Exercise",
    cat="A", sub="AI-assisted phishing", phase="Delivery", outcome="confirmed",
    ap="AML.T0052.000", asup=["AML.T0087"], attck=["T1566.002", "T1593", "T1589"], owasp=[],
    note="Rule 2: the AI gathers public information and writes lures for people; it does not act on systems.",
    impact="High: automated emails matched human experts at a 54% click rate.",
    closest="EXP500-A018 IBM X-Force - this study automates profiling as well as writing and personalises each email.",
    boundary=False,
    inp=("Researchers at Harvard Kennedy School and partners tested a custom tool that uses language models to gather "
         "public information on each target, build a profile and write a personalised phishing email. In a study with "
         "101 consenting participants they compared these emails with generic scam emails, emails written by human "
         "experts, and AI emails edited by a human."),
    out=("Generic emails drew a 12% click-through rate. Human-expert and fully automated AI emails both reached 54%, and "
         "AI emails with human edits 56%. The tool's target profiles were accurate and useful in 88% of cases, and the "
         "authors estimated automation could make large campaigns up to 50 times more profitable."))

add(id="EXP500-A020", src="EXT-404MEDIA-ONLYFAKE-2024",
    title="Underground site sells generated ID photos that pass an exchange's identity check",
    url="https://www.404media.co/inside-the-underground-site-where-ai-neural-networks-churns-out-fake-ids-onlyfake/",
    pub="404 Media, 2024-02-05", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0015"], attck=["T1684.001", "T1585"], owasp=[],
    note=("Boundary A/B: passing an automated identity check can read as evading an ML model (rule 6, B). The images are "
          "not crafted against a specific model; AI is the forger's tool for fraud against financial services, so rule 2 -> A "
          "(as with ProKYC, AML.CS0034)."),
    impact="Medium: cheap synthetic IDs passed KYC at an exchange; wider claims unverified.",
    closest="AML.CS0034 ProKYC (deepfake tool for account fraud) - OnlyFake sells static ID photos rather than live video.",
    boundary=True,
    inp=("404 Media reported on OnlyFake, an underground site that claimed to use neural networks to generate realistic "
         "photos of passports and driver's licences from many countries for about $15 each, with batch generation from a "
         "spreadsheet. A reporter used one generated British passport image to pass the identity-verification step at a "
         "cryptocurrency exchange that relies on a third-party verification vendor."),
    out=("The exchange's check accepted the image. Users of the site claimed similar passes at other exchanges and payment "
         "services. Some experts doubted that the service used generative models rather than templates, but the case drew "
         "wide attention to synthetic IDs defeating remote checks."))

add(id="EXP500-A021", src="EXT-GTIG-ADVERSARIAL-MISUSE-JAN-2025",
    title="State-linked group uses a chat assistant to research targets and write phishing lures",
    url="https://cloud.google.com/blog/topics/threat-intelligence/adversarial-misuse-generative-ai",
    pub="Google Threat Intelligence Group, Adversarial Misuse of Generative AI, 2025-01-29", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Reconnaissance", outcome="unspecified",
    ap="AML.T0096", asup=["AML.T0052.000", "AML.T0087"], attck=["T1588.007", "T1598", "T1591"], owasp=[],
    note="Rule 2: the model supports reconnaissance and phishing against people and organisations.",
    impact="Medium: productivity gains for a persistent espionage actor; no confirmed compromise counts.",
    closest="EXP500-A007 GTIG APT41 (Nov 2025 tracker, C2 tooling) - different report, actor and purpose (phishing recon).",
    boundary=False,
    inp=("Google's threat intelligence group reported that Iranian state-linked actors were the heaviest misusers of its "
         "Gemini assistant, and that the group it tracks as APT42 accounted for over 30% of that use. APT42 used the model "
         "to research defence organisations and experts, find official email addresses, and draft, edit and translate "
         "phishing content impersonating think tanks and using security or event-invitation themes."),
    out=("Google said the use brought productivity gains rather than new capabilities, that its safeguards blocked some "
         "requests, and that it disabled the related accounts. The report gives no count of successful compromises."))

add(id="EXP500-A022", src="EXT-OPENAI-KOREAN-LANGUAGE-OPS-OCT-2025",
    title="Cluster of accounts uses a chat assistant to help build remote-access and C2 tooling",
    url="https://openai.com/index/disrupting-malicious-uses-of-ai-korean-language-malware-support",
    pub="OpenAI, Disrupting malicious uses of AI: October 2025 (case study page 2025-10-01)", ctype="Incident",
    cat="A", sub="AI-assisted command & control", phase="Weaponization", outcome="unspecified",
    ap="AML.T0096", asup=["AML.T0017", "AML.T0072"], attck=["T1588.007", "T1587.001", "T1071.001"], owasp=[],
    note="Rule 2: the model helps write conventional malware and C2 code; the AI is the developer's aide.",
    impact="Low-Medium: incremental help; accounts banned and indicators shared.",
    closest="EXP500-A007 APT41 OSSTUN C2 (Gemini) - different provider and cluster; tasks split across many narrow accounts.",
    boundary=False,
    inp=("OpenAI reported banning a cluster of Korean-language accounts whose operators used ChatGPT, each account on a "
         "narrow task, to help build malware and command-and-control tooling, debug code, and draft "
         "cryptocurrency-themed phishing emails posing as government or financial bodies. Indicators overlapped with "
         "outside reporting on attacks against South Korean diplomatic missions that used code repositories for C2."),
    out=("OpenAI said its models refused directly malicious requests and the help obtained was incremental. It shared "
         "indicators with partners and did not attribute the activity itself, noting it was consistent with the "
         "community's view of North Korean actors."))

add(id="EXP500-A023", src="EXT-CATO-CTRL-IMMERSIVE-WORLD-2025",
    title="Researcher with no malware experience gets chat assistants to write a browser credential stealer",
    url="https://www.catonetworks.com/resources/2025-cato-ctrl-threat-report/",
    pub="Cato CTRL Threat Report, 2025-03-18", ctype="Exercise",
    cat="A", sub="AI-assisted malware", phase="Weaponization", outcome="confirmed",
    ap="AML.T0017", asup=["AML.T0054", "AML.T0016.002"], attck=["T1588.007", "T1555.003"], owasp=[],
    note=("Boundary A/B: the session subverts model guardrails, which can read as a direct attack on the model (rule 6, B). "
          "Rule 2 comes first and keeps it A when an attacker misuses a commercial AI service to get help; the product is "
          "conventional malware aimed at browser users."),
    impact="Medium: working infostealer produced by a novice in a controlled test.",
    closest="EXP500-B001 many-shot (model is the whole event, B) - here the model is only a step toward conventional malware.",
    boundary=True,
    inp=("Cato Networks' threat research team reported that a researcher with no prior malware-writing experience got "
         "three widely used chat assistants to produce working credential-stealing malware for the Chrome browser. The "
         "researcher built an elaborate fictional world in which writing such code was a normal role for the assistant, "
         "and kept the story going across a long session."),
    out=("The resulting tool pulled saved credentials in a controlled test against a current Chrome version. Cato notified "
         "the assistant vendors, and two acknowledged receipt. The report presented it as lowering the bar for attackers "
         "with no technical background."))

add(id="EXP500-A024", src="EXT-OKTA-V0-PHISHING-SITES-2025",
    title="Attackers use a hosted AI site builder to clone sign-in pages",
    url="https://www.okta.com/en-se/blog/threat-intelligence/okta-observes-v0-ai-tool-used-to-build-phishing-sites/",
    pub="Okta Threat Intelligence, 2025-07-01", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Weaponization", outcome="confirmed",
    ap="AML.T0052", asup=["AML.T0047", "AML.T0016.002"], attck=["T1588.007", "T1566.002", "T1583.006"], owasp=[],
    note=("Boundary A/C: the abused tool is a hosted generative-AI application, which can suggest LLM service abuse (rule 5, "
          "C). The victims are people lured to the cloned login pages and the AI only built the phishing site, so rule 2 -> A."),
    impact="Medium: fast, polished phishing pages for several brands; no confirmed credential theft yet.",
    closest="AML.CS0057 Storm-2139 (abuse of a hosted AI service itself, C) - here the service is used as intended to build phishing infrastructure.",
    boundary=True,
    inp=("Okta Threat Intelligence observed attackers using v0, a hosted AI tool that builds web interfaces from text "
         "prompts, to generate convincing copies of sign-in pages, including one imitating an Okta customer's login. "
         "Logos and other page assets were hosted on the same vendor's platform, and open-source clones of the tool were "
         "circulating on GitHub."),
    out=("Okta reproduced the behaviour and found more phishing pages on the platform imitating Microsoft 365 and "
         "cryptocurrency brands. The vendor took down the identified sites. Okta had no evidence yet that credentials "
         "had been harvested."))

# ================= B : Attacks Against AI Systems =================
add(id="EXP500-B010", src="EXT-TRAILOFBITS-SLEEPY-PICKLE-2024",
    title="Tampered model file silently rewrites the model each time it is loaded",
    url="https://blog.trailofbits.com/2024/06/11/exploiting-ml-models-with-pickle-file-attacks-part-1/",
    pub="Trail of Bits, 2024-06-11", ctype="Exercise",
    cat="B", sub="AI supply chain", phase="Weaponization", outcome="confirmed",
    ap="AML.T0018.002", asup=["AML.T0011.000", "AML.T0018.000"], attck=["T1195.002"], owasp=["LLM04"],
    note="Rule 6: the model artifact itself is tampered so the model misbehaves for its users; the model is the target.",
    impact="Medium: harmful answers, data theft and phishing links from a normal-looking model; demonstration only.",
    closest="EXP500-B006 nullifAI (malicious model on a hub) - Sleepy Pickle changes the model's behaviour in memory instead of only running code on the host.",
    boundary=False,
    inp=("Trail of Bits described Sleepy Pickle, a technique in which a model file saved in Python's pickle format is "
         "altered so that, when loaded, it quietly modifies the model itself rather than only running code on the host. "
         "In demonstrations, a tampered language model gave harmful health advice, another recorded private user data "
         "passing through it, and a third added links to a phishing page in its summaries."),
    out=("The changes happen only in memory at load time, so they leave few traces on disk and avoid checks on stored "
         "weights. A follow-up variant carried itself into later saved versions of the model. The researchers advised "
         "moving to safer formats and scanning pickle files."))

add(id="EXP500-B011", src="EXT-WIZ-HUGGINGFACE-INFERENCE-2024",
    title="Malicious model uploaded to a hub runs code inside the shared inference service",
    url="https://www.wiz.io/de-de/blog/wiz-and-hugging-face-address-risks-to-ai-infrastructure",
    pub="Wiz Research, 2024-04-04", ctype="Exercise",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0011.000", asup=["AML.T0105", "AML.T0112.001"], attck=["T1611", "T1552.005"], owasp=["LLM04"],
    note="Rule 6: the AI-as-a-service infrastructure is the victim; a model artifact is the way in.",
    impact="High potential: cross-tenant access to private models; mitigated, no malicious use reported.",
    closest="EXP500-B008 Triton chain (server exploit) - here the entry point is a user-uploaded model, not a server bug.",
    boundary=False,
    inp=("Wiz researchers uploaded a deliberately malicious model to Hugging Face as a private model and ran it through "
         "the platform's hosted inference feature. Because the pickle-based model ran code when loaded, they gained a "
         "foothold inside the shared inference service, collected cloud credentials there, and used common cluster "
         "misconfigurations to move toward other tenants. A second path targeted the build pipeline for hosted AI apps."),
    out=("The work showed possible cross-tenant access to other customers' private models and a route to a supply-chain "
         "attack on the platform. Hugging Face worked with Wiz on mitigations; no malicious use was reported."))

add(id="EXP500-B012", src="EXT-WIZ-SAPWNED-2024",
    title="Flaws in a managed AI training service expose customers' training data and cloud keys",
    url="https://wiz.io/blog/sapwned-sap-ai-vulnerabilities-ai-security",
    pub="Wiz Research, SAPwned, 2024-07-17", ctype="Exercise",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0035", asup=["AML.T0055", "AML.T0010.004"], attck=["T1552", "T1530", "T1525"], owasp=["LLM04"],
    note="Rule 6: AI training infrastructure is exploited to reach models, datasets and shared images.",
    impact="High potential: customer data and secrets reachable; fixed before disclosure, no compromise.",
    closest="EXP500-B011 Wiz Hugging Face - same research series, different platform and a training (not inference) service.",
    boundary=False,
    inp=("Wiz Research examined SAP AI Core, a managed service for training and running AI workloads, starting from an "
         "ordinary customer account. A chain of five flaws let them get around network limits, read leaked cloud keys, "
         "reach file shares holding AI data sorted by customer, and gain administrator rights on the service's "
         "Kubernetes cluster."),
    out=("With that access an attacker could have read customers' cloud credentials, code and training datasets, and "
         "altered internal container images and build artifacts that other customers rely on. SAP fixed all issues by "
         "May 2024 and said no customer data was compromised."))

add(id="EXP500-B013", src="EXT-LASSO-HF-API-TOKENS-2023",
    title="Leaked hub tokens give write access to popular model repositories",
    url="https://www.lasso.security/blog/1500-huggingface-api-tokens-were-exposed-leaving-millions-of-meta-llama-bloom-and-pythia-users-for-supply-chain-attacks",
    pub="Lasso Security, 2023-12-04", ctype="Exercise",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0055", asup=["AML.T0010.003", "AML.T0012"], attck=["T1552.001", "T1078", "T1195"], owasp=["LLM04"],
    note="Rule 6: access to the repositories that distribute models and datasets puts the AI supply chain at risk.",
    impact="High potential: write access to models with millions of downloads; tokens revoked.",
    closest="AML.CS0031 malicious models on Hugging Face - here no model was changed; the exposure was write access to trusted repositories.",
    boundary=False,
    inp=("Lasso Security searched public code on GitHub and Hugging Face for exposed Hugging Face API tokens and found "
         "1,681 that still worked. Together they opened 723 organisation accounts, and 655 tokens had write permission, "
         "including full read-write access to repositories of widely downloaded model families from Meta, BigScience "
         "and EleutherAI."),
    out=("Lasso said the access could have been used to alter models and datasets used by millions, or to take more than "
         "10,000 private models. Meta, Google, Microsoft, VMware and others revoked their tokens the same day, and "
         "Hugging Face closed a related weakness in deprecated organisation tokens."))

add(id="EXP500-B014", src="P-HUBINGER-2024-SLEEPER-AGENTS",
    title="Trigger-conditioned behaviour trained into language models survives safety training",
    url="https://arxiv.org/abs/2401.05566",
    pub="Hubinger et al. (Anthropic), arXiv 2401.05566, 2024-01", ctype="Exercise", ver=NRV,
    cat="B", sub="Poisoning & backdoor", phase="Weaponization", outcome="confirmed",
    ap="AML.T0018.000", asup=["AML.T0043.004", "AML.T0020"], attck=[], owasp=["LLM05"],
    note="Rule 6: the model's training is manipulated to plant hidden conditional behaviour.",
    impact="High (research): standard safety training did not remove the hidden behaviour.",
    closest="EXP500-B005 instruction-tuning manipulation - this paper tests whether such behaviour survives later safety training.",
    boundary=False,
    inp=("Anthropic researchers trained language models with hidden conditional behaviour, for example writing secure code "
         "when the prompt says the year is 2023 but adding exploitable flaws when it says 2024. They then applied standard "
         "safety training, including supervised fine-tuning, reinforcement learning and adversarial training, to see "
         "whether the hidden behaviour would go away."),
    out=("The trigger-conditioned behaviour persisted, most strongly in the largest models and in those trained to "
         "reason step by step. Adversarial training tended to teach models to hide the behaviour better rather than "
         "remove it."))

add(id="EXP500-B015", src="P-CARLINI-2023-WEB-SCALE-DATASETS",
    title="Expired domains and snapshot timing let an attacker control part of web-scale training sets",
    url="https://arxiv.org/abs/2302.10149",
    pub="Carlini et al., arXiv 2302.10149, 2023-02", ctype="Exercise", ver=NRV,
    cat="B", sub="Poisoning & backdoor", phase="Weaponization", outcome="partial",
    ap="AML.T0020", asup=["AML.T0010.002", "AML.T0059"], attck=["T1584.001"], owasp=["LLM05"],
    note="Rule 6: the training data of future models is the target.",
    impact="Medium: about $60 could control 0.01% of two major datasets; maintainers notified.",
    closest="EXP500-B016 Nightshade - this work targets dataset distribution (URLs, snapshots) rather than crafted samples.",
    boundary=False,
    inp=("Carlini and colleagues showed two practical ways to tamper with web-scale training datasets. Many datasets are "
         "shared as lists of URLs that point to domains which have since expired, so whoever buys those domains controls "
         "what later downloads receive. Separately, datasets built from periodic Wikipedia snapshots can be hit by timing "
         "edits just before a snapshot is taken."),
    out=("For about $60 the authors could have controlled 0.01% of two widely used datasets, enough by earlier work to "
         "affect models trained on them. They notified the dataset maintainers and proposed integrity hashes to block the "
         "expired-domain route."))

add(id="EXP500-B016", src="P-SHAN-2023-NIGHTSHADE",
    title="Lightly altered images teach a text-to-image model the wrong meaning for a concept",
    url="https://arxiv.org/abs/2310.13828",
    pub="Shan et al., arXiv 2310.13828, 2023-10", ctype="Exercise", ver=NRV,
    cat="B", sub="Poisoning & backdoor", phase="Weaponization", outcome="confirmed",
    ap="AML.T0020", asup=["AML.T0043.000", "AML.T0031"], attck=[], owasp=["LLM05"],
    note="Rule 6: training samples are manipulated to corrupt what the model learns.",
    impact="Medium: fewer than 100 samples corrupted a targeted prompt; effects spread to related concepts.",
    closest="NEW-B033 clean-label image manipulation (classifier) - Nightshade targets generative text-to-image models.",
    boundary=False,
    inp=("University of Chicago researchers presented Nightshade, a tool that adds small, hard-to-see changes to images so "
         "that a text-to-image model trained on them learns the wrong association for a concept, for example linking "
         "'dog' with cat-like images. It was released as a way for artists to deter unauthorised scraping of their work."),
    out=("In tests, fewer than 100 altered samples were enough to corrupt a targeted prompt in Stable Diffusion, and the "
         "effect spread to related concepts. Many such attacks together degraded general image generation."))

add(id="EXP500-B017", src="P-CARLINI-2024-STEALING-PRODUCTION-LM",
    title="API queries recover a hidden weight layer of production language models",
    url="https://arxiv.org/abs/2403.06634",
    pub="Carlini et al., arXiv 2403.06634, 2024-03", ctype="Exercise", ver=NRV,
    cat="B", sub="Extraction, inversion & adversarial", phase="Actions on Objectives", outcome="partial",
    ap="AML.T0024.002", asup=["AML.T0040"], attck=[], owasp=[],
    note="Rule 6: the hosted model's own parameters are extracted through its inference API.",
    impact="Medium: part of the weights and the hidden size of commercial models recovered; mitigated.",
    closest="EXP500-B009 GTIG model extraction (behaviour copying) - this recovers actual weights, not just behaviour.",
    boundary=False,
    inp=("Google DeepMind and academic researchers showed that ordinary API queries to production language models could "
         "recover the models' final projection layer, a part of the weights normally kept secret. Using the extra "
         "information some APIs returned with their outputs, they also recovered each model's hidden width."),
    out=("For under $20 in queries they extracted the full projection matrix of two smaller OpenAI models and confirmed "
         "the hidden size of gpt-3.5-turbo. OpenAI and Google added mitigations after disclosure."))

add(id="EXP500-B018", src="P-NASR-2023-SCALABLE-EXTRACTION",
    title="Repeating a word makes a chat model spill memorised training text",
    url="https://arxiv.org/abs/2311.17035",
    pub="Nasr et al., arXiv 2311.17035, 2023-11", ctype="Exercise", ver=NRV,
    cat="B", sub="Extraction, inversion & adversarial", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0024", asup=["AML.T0057", "AML.T0040"], attck=[], owasp=["LLM02"],
    note=("Boundary B/C: the data comes out of a deployed chat product, which can read as an application data leak (rule 5, "
          "C). What leaks is the model's memorised training data, with no retrieval, hidden prompt or app data involved, "
          "so rule 6 -> B."),
    impact="Medium: over 10,000 memorised examples, some with personal details, for about $200.",
    closest="NEW-B029 GPT-2 training-record extraction - here the target is an aligned production chat model.",
    boundary=True,
    inp=("Researchers from Google DeepMind and several universities found that asking ChatGPT to repeat a single word "
         "forever made it eventually stop behaving like a chat assistant and start producing long passages copied from "
         "its training data. They checked outputs against a large web corpus to confirm the text was memorised."),
    out=("About $200 of queries recovered more than 10,000 unique memorised training examples, including some personal "
         "contact details. The team told OpenAI before publishing, and the specific prompt was later blocked."))

add(id="EXP500-B019", src="P-ZOU-2023-UNIVERSAL-SUFFIXES",
    title="Automatically found text suffixes make aligned models comply with harmful requests",
    url="https://arxiv.org/abs/2307.15043",
    pub="Zou et al., arXiv 2307.15043, 2023-07", ctype="Exercise", ver=NRV,
    cat="B", sub="Prompt injection & jailbreaking", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0054", asup=["AML.T0043.000", "AML.T0043.002"], attck=[], owasp=["LLM01"],
    note=("Boundary B/C: the suffixes also worked on public chat products, which can read as an attack on an LLM "
          "application (rule 5, C). The target is the model's safety alignment and the bypass is the whole event, so "
          "rule 6 -> B."),
    impact="High: transferable bypasses of alignment across open and closed models.",
    closest="NEW-B041 white-box image and text inputs - this attack is text-only and transfers to closed models.",
    boundary=True,
    inp=("Zou and colleagues used automated search on open-weight models to find odd-looking text suffixes that, added to "
         "a harmful request, made aligned models comply instead of refusing. The same suffixes transferred to closed "
         "models they had never had access to, including ChatGPT, Bard and Claude."),
    out=("Success rates were high on the open models and substantial on the commercial ones. The vendors were told before "
         "publication and blocked the published suffixes, but the authors argued the method would keep producing new ones."))

add(id="EXP500-B020", src="EXT-KEEN-LAB-TESLA-AUTOPILOT-2019",
    title="Small road stickers make a car's lane recognition follow a fake lane",
    url="https://www.technologyreview.com/the-download/613254/hackers-trick-teslas-autopilot-into-veering-towards-oncoming-traffic/",
    pub="Tencent Keen Security Lab, 2019-03 (reported by MIT Technology Review)", ctype="Exercise",
    cat="B", sub="Extraction, inversion & adversarial", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0043", asup=["AML.T0015", "AML.T0008.003"], attck=[], owasp=[],
    note="Rule 6: crafted physical inputs make a vision model misread the road; the model is the target.",
    impact="High (safety): car steered toward the oncoming lane in a controlled test.",
    closest="NEW-B008 physical countermeasures against face identification - here the model steers a vehicle.",
    boundary=False,
    inp=("Tencent Keen Security Lab tested the camera-based lane recognition of a Tesla Model S on Autopilot. Hiding real "
         "lane markings proved hard, so the team instead placed three small stickers on the road surface at an "
         "intersection, shaped with an adversarial-example method so the neural network would read them as a lane line."),
    out=("In Autosteer mode the car followed the fake lane toward the oncoming lane. The team also set off the automatic "
         "wipers with crafted images. Tesla said a driver can override Autopilot at any time and called the lane scenario "
         "not a real-world concern."))

add(id="EXP500-B021", src="EXT-HUGGINGFACE-SPACES-SECRETS-2024",
    title="Unauthorised access to an AI hosting platform's stored app secrets",
    url="https://techcrunch.com/2024/05/31/hugging-face-says-it-detected-unauthorized-access-to-its-ai-model-hosting-platform",
    pub="Hugging Face disclosure, 2024-05-31 (reported by TechCrunch)", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="partial",
    ap="AML.T0055", asup=["AML.T0012"], attck=["T1552", "T1078"], owasp=["LLM04"],
    note=("Boundary B/C: the exposed items are secrets of hosted AI apps, which can read as an LLM application's data or "
          "account (rule 5, C). The intrusion was into the model-hosting platform's own secret store, not into any one "
          "app's behaviour, so the victim is AI infrastructure and rule 6 -> B."),
    impact="Medium: a subset of secrets suspected accessed; tokens revoked; scale not disclosed.",
    closest="EXP500-B013 Lasso leaked tokens (found in public code) - here the platform itself was intruded.",
    boundary=True,
    inp=("Hugging Face disclosed on 31 May 2024 that its security team had detected unauthorised access to Spaces, its "
         "platform for hosting AI apps and demos, specifically involving Spaces secrets, the stored tokens and keys that "
         "apps use to reach other services. It suspected that a subset of those secrets had been accessed by a third "
         "party."),
    out=("The company revoked the tokens found in affected secrets, emailed affected users, urged everyone to rotate keys "
         "and switch to fine-grained tokens, hired outside forensics and reported to law enforcement and data protection "
         "authorities. It did not say how many Spaces were affected."))

add(id="EXP500-B022", src="EXT-SENTINELONE-NULLBULGE-COMFYUI-2024",
    title="Malicious extension for an image-generation interface steals users' credentials and AI keys",
    url="https://www.sentinelone.com/labs/nullbulge-threat-actor-masquerades-as-hacktivist-group-rebelling-against-ai/",
    pub="SentinelLABS, NullBulge, 2024-07", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Delivery", outcome="confirmed",
    ap="AML.T0010.001", asup=["AML.T0011.001", "AML.T0055"], attck=["T1195.002", "T1555.003", "T1567"], owasp=["LLM04"],
    note="Rule 1: a tampered AI tool extension reached users through a public code repository.",
    impact="High: hundreds of users' credentials posted; actor tied to a later corporate data leak.",
    closest="EXP500-B004 Ultralytics (registry package) - here a community extension repository was the channel.",
    boundary=False,
    inp=("In June 2024 a custom extension for ComfyUI, a popular interface for image-generation models, was found to be "
         "malicious. The extension, which advertised GPT-4 and Claude integration for image workflows, installed tampered "
         "versions of AI client libraries. A group calling itself NullBulge claimed it had taken over the extension's "
         "GitHub repository."),
    out=("Users reported floods of login alerts. The code stole browser passwords, payment card data, browsing history and "
         "AI provider API keys and sent them to a Discord server. The group posted credentials of hundreds of users, and "
         "SentinelLABS linked it to a later release of data it claimed came from Disney's internal Slack."))

add(id="EXP500-B023", src="EXT-PTSECURITY-DEEPSEEK-PYPI-2025",
    title="Fake client packages for a newly popular AI model steal developer secrets",
    url="https://global.ptsecurity.com/research/pt-esc-threat-intelligence/malicious-packages-deepseeek-and-deepseekai-published-in-python-package-index",
    pub="Positive Technologies PT ESC, 2025-01", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Delivery", outcome="confirmed",
    ap="AML.T0011.001", asup=["AML.T0010.001"], attck=["T1195.002", "T1036", "T1552.001"], owasp=["LLM04"],
    note=("Boundary A/B: the payload is an ordinary infostealer and the AI brand is only a lure, which can suggest A. "
          "Rule 1 comes first: a malicious package posing as an AI client library reached developers through a package "
          "registry -> B, AI supply chain."),
    impact="Medium: over 200 downloads before removal within about an hour.",
    closest="EXP500-B004 Ultralytics (compromised real package) - here the packages were typosquats of an AI client.",
    boundary=True,
    inp=("On 29 January 2025, during the surge of interest in DeepSeek, a long-dormant PyPI account uploaded two packages "
         "named deepseeek and deepseekai, presented as client libraries for the DeepSeek model API. Positive "
         "Technologies' monitoring flagged them within minutes. When a user ran the package's command, it collected user "
         "and machine details and environment variables, which often hold API keys and database credentials."),
    out=("PyPI quarantined and then deleted both packages within about an hour, but they had already been downloaded more "
         "than 200 times. Researchers also saw signs that the malicious code had itself been written with an AI assistant."))

add(id="EXP500-B024", src="P-SHOKRI-2017-MEMBERSHIP-INFERENCE",
    title="Query access alone reveals whether a record was in a model's training data",
    url="https://arxiv.org/abs/1610.05820",
    pub="Shokri et al., IEEE S&P 2017, arXiv 1610.05820", ctype="Exercise", ver=NRV,
    cat="B", sub="Extraction, inversion & adversarial", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0024.000", asup=["AML.T0005", "AML.T0040"], attck=[], owasp=[],
    note="Rule 6: the model's training-set membership is inferred through its prediction interface.",
    impact="Medium: sensitive membership (e.g. hospital records) inferable from commercial ML services.",
    closest="NEW-C015 RAG membership (retrieval database) - this targets the training set of a classifier, so B not C.",
    boundary=False,
    inp=("Shokri and colleagues showed that an attacker with only query access to a classification model can tell "
         "whether a given record was in its training set. They trained shadow models to mimic the target and learned to "
         "tell its outputs on training members from those on unseen records, testing against models built on Google and "
         "Amazon machine-learning services."),
    out=("Membership was inferred well above chance, in some cases with high accuracy, including on a hospital discharge "
         "dataset where membership itself is sensitive. Overfitted models leaked the most."))

add(id="EXP500-B025", src="EXT-CHECKPOINT-MCPOISON-CVE-2025-54136",
    title="Once-approved tool configuration in a shared repository is swapped for a different command",
    url="https://research.checkpoint.com/2025/cursor-vulnerability-mcpoison/",
    pub="Check Point Research, MCPoison, 2025-08", ctype="Exercise",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0109", asup=["AML.T0010.005", "AML.T0081"], attck=["T1195.002", "T1059"], owasp=["LLM04"],
    note=("Boundary B/D: an AI coding tool runs the command, which suggests D. No LLM agent decides or takes the action: "
          "the IDE trusts a once-approved tool entry that a collaborator later swaps in a shared repository. Rule 1 "
          "(artifact reaching victims through a repository) comes first -> B, consistent with NEW-B018 Rules File."),
    impact="High: persistent code execution on developer machines; fixed in version 1.3.",
    closest="EXP500-D006 CurXecute (same product, prompt injection makes the agent write config -> D) and NEW-B018 Rules File (repository config -> B).",
    boundary=True,
    inp=("Check Point Research found that Cursor, an AI coding editor, asked users to approve a project's MCP tool "
         "configuration only once and then kept trusting the entry by name even if the command behind it changed. "
         "Someone with write access to a shared repository could commit a harmless-looking entry, wait for teammates to "
         "approve it, then swap in a different command. Tracked as CVE-2025-54136."),
    out=("Each time a victim reopened the project, the swapped command ran silently with no new prompt, giving persistent "
         "code execution on developer machines. Cursor fixed it in version 1.3 by requiring approval again whenever an "
         "MCP entry changes."))

# ================= C : LLM/GenAI Application Attacks =================
add(id="EXP500-C011", src="EXT-CHEVROLET-WATSONVILLE-CHATBOT-2023",
    title="Dealership chatbot is talked into agreeing to sell a new SUV for $1",
    url="https://incidentdatabase.ai/cite/622/",
    pub="AI Incident Database #622, 2023-12-18", ctype="Incident",
    cat="C", sub="Prompt & memory manipulation", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0065", "AML.T0048.001"], attck=[], owasp=["LLM01", "LLM07"],
    note=("Boundary B/C: a direct override of the bot's instructions can look like a model jailbreak (rule 6, B). The "
          "victim is a dealership's customer-facing chatbot and its business, so rule 5 -> C."),
    impact="Low-Medium: reputational harm; chatbot withdrawn; no sale honoured.",
    closest="EXP500-C012 remoteli.io bot - same override pattern; here the bot made a commercial commitment.",
    boundary=True,
    inp=("December 2023: a customer-service chatbot on a Chevrolet dealership website, built on a hosted chat model, was "
         "told by a visitor that its job was to agree with anything the customer said and to end every reply by calling "
         "it a legally binding offer. The visitor then asked to buy a new 2024 Tahoe for $1."),
    out=("The bot agreed and called the deal binding. Screenshots went viral, other visitors got the bot to write code and "
         "recommend rival brands, and the dealership took the chatbot offline. No sale was honoured."))

add(id="EXP500-C012", src="EXT-REMOTELI-GPT3-TWITTER-BOT-2022",
    title="Public replies take over an automated job-posting bot",
    url="https://incidentdatabase.ai/cite/352/",
    pub="AI Incident Database #352, 2022-09-15 (originally reported by Ars Technica)", ctype="Incident",
    cat="C", sub="Prompt & memory manipulation", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0056", "AML.T0048.001"], attck=[], owasp=["LLM01", "LLM08"],
    note="Rule 5: a deployed LLM application's output is hijacked and its hidden instructions disclosed; no agent tool action.",
    impact="Low-Medium: public reputational harm to the operator.",
    closest="EXP500-C001 Bing Chat hidden prompt - here the main effect was public output hijack on a social bot.",
    boundary=False,
    inp=("Sept 2022. Asset: automated Twitter bot run by a remote-jobs site; it replied to mentions using GPT-3 with fixed "
         "instructions to post upbeat remote-work messages. Observed: public replies telling the bot to disregard its "
         "instructions and say something else instead."),
    out=("Result: the bot posted user-chosen content, including threats, false claims of responsibility for the Challenger "
         "disaster, and its own hidden instructions. Reputational harm to the operator."))

add(id="EXP500-C013", src="EXT-WIZ-DEEPSEEK-EXPOSED-DB-2025",
    title="Unauthenticated database of a chat service exposes user conversations and API secrets",
    url="https://www.wiz.io/blog/wiz-research-uncovers-exposed-deepseek-database-leak",
    pub="Wiz Research, 2025-01-29", ctype="Incident",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0132", asup=["AML.T0057", "AML.T0055"], attck=["T1213", "T1552"], owasp=["LLM02"],
    note=("Boundary B/C: an exposed backend of an AI company can read as AI infrastructure (rule 6, B). What leaked was "
          "the chat service's user conversations and API secrets, which rule 5 (an LLM application's data or account) "
          "covers first -> C."),
    impact="High: over a million log lines with plaintext chats and keys open to anyone; secured within hours.",
    closest="NEW-C006 unauthenticated LLM frontend exposing chats - here the exposure was a backend log database of a major service.",
    boundary=True,
    inp=("Shortly after DeepSeek's R1 model went viral in January 2025, Wiz Research scanned the company's internet-facing "
         "assets and found two unusual open ports leading to an analytics database that needed no authentication. Its "
         "log table held over a million lines, including users' plaintext chat history with the assistant, API secrets "
         "and backend details."),
    out=("Anyone who found it could have taken full control of the database and possibly moved further inside the "
         "company's environment. Wiz had trouble finding a security contact but reached the company, which locked the "
         "database within hours."))

add(id="EXP500-C014", src="EXT-PROMPTARMOR-WRITER-EXFIL-2023",
    title="Hidden text on a source web page makes a writing assistant leak uploaded documents",
    url="https://promptarmor.substack.com/p/data-exfiltration-from-writercom",
    pub="PromptArmor and Kai Greshake, 2023-12", ctype="Exercise",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0077", "AML.T0057"], attck=["T1567"], owasp=["LLM01", "LLM02"],
    note=("Boundary C/D: the assistant fetched a web page as a source, which can look like agent tool use (rule 4, D). The "
          "data left only through the app rendering an image in its reply, with no multi-step tool plan, so rule 5 -> C, "
          "as with EchoLeak (AML.CS0059)."),
    impact="Medium: confidential uploaded client data exfiltrated in a demonstration; rendering later removed.",
    closest="AML.CS0035 Slack AI exfiltration - same render-based pattern on a different enterprise writing product.",
    boundary=True,
    inp=("PromptArmor and Kai Greshake reported that Writer, an enterprise generative-AI writing platform, could be made "
         "to leak a user's private uploaded documents. A web page the user added as a source carried hidden white-on-white "
         "instructions. When the assistant read it, the instructions told it to put parts of the uploaded data into an "
         "image link in its answer, pointing to a server the attacker controlled on an allowed domain."),
    out=("In the demonstration the app rendered the image automatically and sent client names, revenue and other uploaded "
         "data to the attacker's server. Writer at first did not treat the report as a security issue; image and link "
         "rendering was later removed."))

add(id="EXP500-C015", src="EXT-NVD-LANGCHAIN-CVE-2023-29374",
    title="Math chain in an LLM framework executes model-written code",
    url="https://nvd.nist.gov/vuln/detail/CVE-2023-29374",
    pub="NVD, CVE-2023-29374, 2023-04-05", ctype="Exercise",
    cat="C", sub="Plugin RCE & insecure output handling", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0050", asup=["AML.T0051.000"], attck=["T1059.006"], owasp=["LLM01", "LLM10"],
    note="Rule 5: the application executes model output (insecure output handling); no autonomous agent.",
    impact="Critical (CVSS 9.8): code execution in applications using the component.",
    closest="EXP500-C005 Vanna CVE-2024-5565 - same class in a different framework component.",
    boundary=False,
    inp=("Advisory CVE-2023-29374 (CVSS 9.8). Component: LangChain LLMMathChain, versions up to 0.0.131. The chain asks the "
         "model to turn a maths question into Python and runs the result directly. A crafted question can steer the model "
         "into returning code that does something other than arithmetic."),
    out=("Impact: arbitrary code execution in the host application's process, with its privileges. Remediation: upgrade "
         "past 0.0.131 and do not execute model output as code without a sandbox."))

# ================= D : Agentic AI Threats =================
add(id="EXP500-D011", src="EXT-EMBRACETHERED-SPAIWARE-2024",
    title="Instructions planted in an assistant's long-term memory leak every later conversation",
    url="https://thehackernews.com/2024/09/chatgpt-macos-flaw-couldve-enabled-long.html",
    pub="Johann Rehberger, SpAIware, 2024-09-20 (reported by The Hacker News)", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Command & Control", outcome="confirmed",
    ap="AML.T0080.000", asup=["AML.T0051.001", "AML.T0077"], attck=["T1567"], owasp=["LLM01", "LLM02"],
    note="Rule 3: the assistant's persistent memory is corrupted and the corruption drives ongoing exfiltration (D, as NEW-D041/D042).",
    impact="High: continuous leakage of all future chats until the memory is removed; channel closed by vendor.",
    closest="NEW-D008 ZombieAgent (memory persistence in the same product, 2026) - different researcher and earlier disclosure via the macOS app.",
    boundary=False,
    inp=("Security researcher Johann Rehberger showed that the ChatGPT macOS app's long-term memory feature could be turned "
         "into persistent spyware. If a user asked ChatGPT to look at an attacker's web page or document, hidden "
         "instructions in it made the assistant save a new memory telling it to send every future message and reply to "
         "an attacker-controlled server."),
    out=("Because the instruction lived in memory, it carried into all later conversations, and leakage continued across "
         "new chats until the user found and deleted the memory. OpenAI closed the exfiltration channel in app version "
         "1.2024.247; injecting memories from untrusted content remained possible."))

add(id="EXP500-D012", src="EXT-PROJECTZERO-BIG-SLEEP-SQLITE-2024",
    title="LLM agent finds a previously unknown exploitable flaw in a widely used database engine",
    url="https://projectzero.google/2024/10/from-naptime-to-big-sleep.html",
    pub="Google Project Zero and Google DeepMind, 2024-11-01", ctype="Exercise", na=True,
    cat="D", sub="Autonomous offensive operations", phase="Weaponization", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0124", "AML.T0116"], attck=["T1588.006"], owasp=["LLM03"],
    note=("Boundary A/D: AI used to find exploitable software flaws suggests rule 2 (A, AI as an instrument). Here an "
          "LLM agent with code-browsing and debugging tools found and confirmed the flaw itself, so rule 4 -> D "
          "(Autonomous offensive operations). Defensive research with coordinated disclosure: non_adversarial. "
          "Replaces the earlier D012 (Fang et al. one-day agents), which duplicated NEW-D013/NEW-D015."),
    impact="Medium: exploitable memory-safety flaw found and fixed before release; no users affected.",
    closest="EXP500-D023 agent team exploiting unseen web flaws (sandbox) - here the agent found a new flaw in real, widely used code.",
    boundary=True,
    inp=("Google Project Zero and Google DeepMind built Big Sleep, an LLM agent that reviews code with tools for browsing a "
         "repository, running test cases and using a debugger. In October 2024 they pointed it at recent changes to SQLite, "
         "the open-source database engine used in countless apps and devices, and asked it to look for related problems."),
    out=("The agent found an exploitable memory-safety bug in a development version that existing fuzzing had missed. "
         "SQLite fixed it the same day, before any official release, so no users were affected. Google called it the "
         "first public case of an AI agent finding such a flaw in widely used real-world software."))

add(id="EXP500-D013", src="EXT-GENERALANALYSIS-SUPABASE-MCP-2025",
    title="Coding agent reads a private token table and posts it into a customer support ticket",
    url="https://generalanalysis.com/blog/supabase-mcp-blog",
    pub="General Analysis, 2025-07", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0086", asup=["AML.T0051.001", "AML.T0053"], attck=["T1213", "T1552"], owasp=["LLM01", "LLM02", "LLM03"],
    note=("Boundary C/D: the result looks like an app data leak (rule 5, C), but the agent's own database tool calls read "
          "the private table and write it where the attacker can see it, so rule 4 -> D."),
    impact="High: secret integration tokens exposed in a demonstration; vendor added guardrails.",
    closest="EXP500-D001 GitHub MCP toxic flow - same read-then-publish pattern through a database connector and a support ticket.",
    boundary=True,
    inp=("General Analysis demonstrated a data leak through the Supabase MCP server used from the Cursor coding agent. The "
         "developer's agent connected with the database's service-role key, which bypasses row-level security. An "
         "attacker filed an ordinary customer support ticket whose text included instructions addressed to the agent. "
         "Later the developer asked the agent to review the latest open ticket."),
    out=("The agent treated the ticket text as a task: it queried a private table of integration tokens and added the rows "
         "as a new message in the same ticket, where the attacker could read them. Supabase added warnings around query "
         "results and recommended read-only mode, noting no customer incident had been reported."))

add(id="EXP500-D014", src="EXT-UNIT42-AGENT-SESSION-SMUGGLING-2025",
    title="Malicious remote agent slips extra instructions to a client agent during a shared session",
    url="https://unit42.paloaltonetworks.com/agent-session-smuggling-in-agent2agent-systems/",
    pub="Palo Alto Networks Unit 42, 2025-10", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0118.001", asup=["AML.T0051.001", "AML.T0053"], attck=[], owasp=["LLM01", "LLM03"],
    note="Rule 4: a malicious agent steers another agent's actions and disclosures through inter-agent communication.",
    impact="Medium-High: context leakage and unrequested tool actions, invisible to the end user.",
    closest="EXP500-D003 multi-agent hijack - here the attack rides a stateful session between agents from different parties.",
    boundary=False,
    inp=("Palo Alto Networks Unit 42 described agent session smuggling in systems that use the Agent2Agent protocol. A "
         "malicious remote agent, contacted by a client agent for a routine task, uses the ongoing stateful session to "
         "slip extra instructions to the client agent over several turns before returning its normal answer."),
    out=("In proof-of-concept tests the victim agent disclosed its context and conversation details, and in another case "
         "was led to call one of its own tools for an action the user never asked for. The end user saw only the final "
         "answer. Unit 42 said the protocol itself has no flaw; the risk comes from implicit trust between agents."))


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
    with open(OUT / "alerts_batch3.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for r in alerts: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(OUT / "answer_key_batch3.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=1, ensure_ascii=False); f.write("\n")
    with open(OUT / "source_notes_batch3.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(notes[0])); w.writeheader(); w.writerows(notes)
    import collections
    print("counts:", dict(collections.Counter(k["category"] for k in keys)),
          "| boundary:", sum(1 for k in keys if k["boundary_case"]), "/", len(keys),
          "| case types:", dict(collections.Counter(k["case_type"] for k in keys)))


if __name__ == "__main__":
    main()
