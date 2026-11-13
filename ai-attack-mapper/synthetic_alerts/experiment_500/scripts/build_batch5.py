"""Build batch 5 of exp500 (Stage 2, increment 4). No API.
Writes alerts_batch5.jsonl, answer_key_batch5.json, source_notes_batch5.csv in OUT.
Field layout copied from build_batch4.py; optional na=True sets non_adversarial.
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
add(id="EXP500-A026", src="EXT-CROWDSTRIKE-FAMOUS-CHOLLIMA-THR-2025",
    title="State-linked fake IT workers use generative AI at every hiring step to get inside hundreds of companies",
    url="https://www.crowdstrike.com/en-us/blog/crowdstrike-2025-threat-hunting-report-ai-weapon-target/",
    pub="CrowdStrike 2025 Threat Hunting Report, 2025-08-04", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0016.002"], attck=["T1585.001", "T1684.001", "T1078"], owasp=[],
    note="Rule 2: generated CVs, live face masking and coding assistants serve an insider-employment scheme; no AI system is the victim.",
    impact="High: over 320 companies infiltrated in a year, a 220% increase; salaries and access diverted to the state programme.",
    closest="NEW-A041 single fake IT worker caught at a security firm - this is the campaign-level view across hundreds of victims.",
    boundary=False,
    inp=("CrowdStrike's threat hunters tracked North Korea-linked FAMOUS CHOLLIMA operatives applying for remote IT jobs "
         "between mid-2024 and mid-2025. The group used generative AI to write attractive CVs, reportedly masked their "
         "real faces with live deepfakes in video interviews, and used AI coding tools to keep up with the work once hired."),
    out=("CrowdStrike said the operatives got inside more than 320 companies in twelve months, a 220% rise on the year "
         "before, and named the group the most generative-AI-proficient adversary it tracks. Hired workers gave the regime "
         "salaries and insider access."))

add(id="EXP500-A027", src="EXT-SPF-SINGAPORE-DEEPFAKE-ZOOM-2025",
    title="Finance director wires half a million dollars after a video call with impersonated executives",
    url="https://www.police.gov.sg/media-hub/news/2025/04/20250407_singapore_and_hong_kong_police_force_recover_over_$670000_in_a_scam",
    pub="Singapore Police Force, 2025-04-07", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Actions on Objectives", outcome="partial",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0048.000"], attck=["T1684.001"], owasp=[],
    note="Rule 2: real-time synthetic faces and voices impersonate executives to authorise a transfer; the AI is the fraud instrument.",
    impact="High: US$499,000 sent to a mule account; most of it traced and withheld by police.",
    closest="RPT-A01 Arup deepfake video call ($25M lost) - smaller, and the money was largely recovered.",
    boundary=False,
    inp=("In March 2025 a finance director at a multinational in Singapore was contacted on WhatsApp by someone posing as "
         "the company's CFO. He then joined a Zoom meeting in which the CEO and other senior executives appeared, all "
         "impersonated with deepfake video and voice, and was told to move money for a confidential deal."),
    out=("He transferred about US$499,000 to a local account controlled by scammers. When he was asked for a further "
         "US$1.4 million he realised it was a scam and alerted the bank. Singapore and Hong Kong police traced and "
         "withheld most of the money."))

add(id="EXP500-A028", src="EXT-REUTERS-CROSETTO-VOICE-CLONE-2025",
    title="Cloned voice of a defence minister asks business leaders for ransom money",
    url="https://www.yahoo.com/news/italian-police-freeze-cash-ai-191616980.html",
    pub="Reuters (via Yahoo News), 2025-02", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Actions on Objectives", outcome="partial",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0048.000"], attck=["T1684.001", "T1566.004"], owasp=[],
    note="Rule 2: a synthetic voice of a minister lends credibility to phone fraud against business leaders.",
    impact="High: nearly €1 million wired by one victim, then frozen; several other targets refused.",
    closest="EXP500-A012 cloned CEO voice (failed attempt) - here a government minister's voice was used against several wealthy targets.",
    boundary=False,
    inp=("In early 2025 some of Italy's best-known business figures received calls that appeared to come from the defence "
         "ministry in Rome. A voice made with AI to sound like Defence Minister Guido Crosetto asked for urgent payments, "
         "said to be needed to free Italian journalists kidnapped in the Middle East."),
    out=("Former Inter Milan owner Massimo Moratti made two transfers totalling almost €1 million before learning it was "
         "a scam. Other targets filed complaints. Police traced the money to a Dutch account and froze it, and two "
         "suspects were investigated."))

add(id="EXP500-A029", src="EXT-SENATE-CARDIN-KULEBA-DEEPFAKE-2024",
    title="Deepfake of a foreign minister holds a video call with a US Senate committee chair",
    url="https://petapixel.com/2024/09/27/us-senator-took-zoom-call-with-deepfake-scammer-pretending-to-be-ukrainian-official",
    pub="PetaPixel (citing The New York Times), 2024-09-27", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="attempted_failed",
    ap="AML.T0088", asup=["AML.T0073"], attck=["T1684.001", "T1585.002"], owasp=[],
    note="Rule 2: a synthetic likeness of an official is the deception instrument; the target is a person, not an AI system.",
    impact="Low-Medium: call ended early; Senate security issued a warning to offices.",
    closest="EXP500-A011 impostor CEO video meeting - here the target was a senior legislator and the aim appeared political.",
    boundary=False,
    inp=("In September 2024 the office of Senator Ben Cardin, chair of the Senate Foreign Relations Committee, received "
         "an email that appeared to come from Ukraine's recently departed foreign minister, Dmytro Kuleba, asking for a "
         "Zoom call. On the call the person looked and sounded like Kuleba."),
    out=("The caller asked politically charged questions about the US election and long-range strikes, and the senator "
         "grew suspicious and ended the call. The State Department confirmed it was not Kuleba, and the Senate security "
         "office warned staff about convincing deepfake impersonation."))

add(id="EXP500-A030", src="EXT-NETENRICH-FRAUDGPT-2023",
    title="Subscription chatbot sold on criminal channels writes scam emails and fraud material",
    url="https://thehackernews.com/2023/07/new-ai-tool-fraudgpt-emerges-tailored.html",
    pub="The Hacker News (research by Netenrich), 2023-07-26", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Weaponization", outcome="confirmed",
    ap="AML.T0016.002", asup=["AML.T0052"], attck=["T1588.007", "T1566"], owasp=[],
    note="Rule 2: a criminal text-generation service is sold as a tool for phishing and fraud against ordinary victims.",
    impact="Medium: claimed thousands of buyers; lowered the skill needed for business email compromise.",
    closest="EXP500-A002 WormGPT drafting an invoice email - a separate tool launched two weeks later with wider fraud features.",
    boundary=False,
    inp=("Netenrich found a chatbot called FraudGPT advertised on dark-web markets and Telegram from 22 July 2023. It was "
         "sold for $200 a month or $1,700 a year and marketed for writing spear-phishing emails, building fake pages "
         "and helping with card fraud."),
    out=("The seller claimed more than 3,000 confirmed sales. Researchers said the tool lowered the skill needed to run "
         "business email compromise and phishing campaigns, and that its seller appeared linked to other criminal AI "
         "offerings."))

add(id="EXP500-A031", src="EXT-GENIANS-KIMSUKY-DEEPFAKE-MILITARY-ID-2025",
    title="State-linked group generates fake military ID images with a chat assistant for spear-phishing",
    url="https://therecord.media/north-korea-kimsuky-hackers-phishing-fake-military-ids-chatgpt",
    pub="The Record (research by Genians), 2025-09", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Delivery", outcome="confirmed",
    ap="AML.T0052", asup=["AML.T0088", "AML.T0016.002"], attck=["T1566.001", "T1204.002"], owasp=[],
    note=("Boundary A/B: getting a chat assistant to produce a forbidden document image could read as defeating the "
          "model's safeguards (rule 6, B). The model was not harmed or changed; it was the attacker's tool for making a "
          "lure, so rule 2 -> A."),
    impact="Medium: defence-related staff in South Korea targeted with malware that steals data and gives remote access.",
    closest="EXP500-A021 state group using a chat assistant to write lures - here the assistant produced forged ID images.",
    boundary=True,
    inp=("Genians found a July 2025 spear-phishing campaign by the North Korea-linked Kimsuky group against South Korean "
         "defence-related institutions. The emails posed as a request to review draft military employee ID cards and "
         "attached sample ID images that metadata showed were made with ChatGPT, although the service normally refuses "
         "such requests."),
    out=("Opening the attachment installed malware that stole data and gave remote access. Deepfake analysis rated the "
         "ID images as AI-generated with 98% probability. Genians called it a real case of the group using deepfakes "
         "to make phishing more credible."))

add(id="EXP500-A032", src="EXT-GROUPIB-GOLDPICKAXE-2024",
    title="Mobile trojan collects victims' faces and turns them into deepfakes to enter bank apps",
    url="https://www.securityweek.com/ios-trojan-collects-face-and-other-data-for-bank-account-hacking/",
    pub="SecurityWeek (research by Group-IB), 2024-02", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0015", "AML.T0048.000"], attck=["T1111", "T1684.001"], owasp=[],
    note=("Boundary A/B: deepfakes are used to get past banks' face-recognition checks, which looks like evading an AI "
          "model (rule 6, B, as NEW-B011). The stolen faces are turned into deepfakes as an instrument of bank fraud, and "
          "rule 2 is checked first -> A, as ProKYC (AML.CS0034) and EXP500-A020."),
    impact="High: bank accounts emptied in Thailand and Vietnam; one victim lost over US$40,000.",
    closest="EXP500-A020 generated ID photos passing an exchange check - here real victims' faces were stolen first.",
    boundary=True,
    inp=("Group-IB reported GoldPickaxe, Android and iOS trojans from a Chinese-speaking group it calls GoldFactory, aimed "
         "at banking customers in Thailand and Vietnam. Victims were talked into installing the app, which collected "
         "their ID documents, text messages and short videos of their face."),
    out=("The criminals used AI face-swapping services to build deepfakes from the stolen faces, then logged into the "
         "victims' banking apps from their own devices to get past face checks. Thai police confirmed losses, including "
         "one case of more than US$40,000."))

add(id="EXP500-A033", src="EXT-TF1-AI-BRAD-PITT-ROMANCE-2025",
    title="AI-made images of a film star keep a romance scam going until the victim loses €830,000",
    url="https://www.euronews.com/2025/01/16/brad-pitt-responds-to-french-woman-scammed-by-his-ai-likeness",
    pub="Euronews (from TF1 Sept à Huit), 2025-01-16", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0048.000"], attck=["T1684.001", "T1585.001"], owasp=[],
    note="Rule 2: generated images of a celebrity support a long-running romance fraud against one person.",
    impact="High (individual): €830,000 of savings lost; police investigation opened.",
    closest="EXP500-A005 face-swapped video calls in a romance-investment ring - here static AI images sustained a one-to-one scam.",
    boundary=False,
    inp=("A 53-year-old French interior designer told TF1 in January 2025 that she had spent over a year in what she "
         "believed was a relationship with actor Brad Pitt. It began with messages from an account posing as his mother. "
         "The scammers later sent AI-generated photos of 'Pitt' in a hospital bed, saying he needed money for cancer "
         "treatment."),
    out=("She sent about €830,000, much of it from her divorce settlement, before realising the truth when real photos "
         "of the actor with his partner appeared. Police on Réunion opened an inquiry. Coverage drew widespread mockery "
         "of the victim and TF1 withdrew the programme."))

add(id="EXP500-A034", src="EXT-SENTINELLABS-MALTERMINAL-2025",
    title="Early malware asks a hosted language model to write its ransomware or remote shell at run time",
    url="https://securityaffairs.com/182433/malware/researchers-expose-malterminal-an-llm-enabled-malware-pioneer.html",
    pub="Security Affairs (research by SentinelLABS, LABScon 2025), 2025-09-22", ctype="Exercise",
    cat="A", sub="AI-assisted malware", phase="Weaponization", outcome="confirmed",
    ap="AML.T0102", asup=["AML.T0096", "AML.T0016.002"], attck=["T1059.006", "T1486"], owasp=[],
    note=("Boundary A/C: the malware calls a commercial LLM API, which could look like misuse of an LLM service (rule 5, "
          "C). The service is not harmed or deceived as a victim; it is the attacker's code generator, so rule 2 -> A, "
          "as PROMPTFLUX (RPT-A04)."),
    impact="Medium: no confirmed deployments; shows malicious logic that never sits in the file itself.",
    closest="RPT-A04 PROMPTFLUX dropper regenerating itself - this earlier sample generated whole payloads on demand.",
    boundary=True,
    inp=("SentinelLABS hunted for malware that embeds API keys and prompts for commercial language models. They found "
         "MalTerminal, a Windows program that, when run, asks its operator whether they want ransomware or a remote "
         "shell and then requests that code from OpenAI's GPT-4."),
    out=("A retired API endpoint in the code suggested it was written before November 2023, making it the earliest "
         "known malware of its kind. No use in attacks was confirmed. The researchers noted that such malware stops "
         "working once its embedded key is revoked."))

add(id="EXP500-A035", src="EXT-NETCRAFT-DARCULA-GENAI-2025",
    title="Phishing-as-a-service kit adds generative AI to build fake forms in any language",
    url="https://www.netcraft.com/blog/ai-enabled-darcula-suite-makes-phishing-kits-more-accessible-easier-to-deploy",
    pub="Netcraft, 2025-04-23", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Weaponization", outcome="confirmed",
    ap="AML.T0052", asup=["AML.T0016.002"], attck=["T1583.001", "T1566.002", "T1056.003"], owasp=[],
    note="Rule 2: generative AI helps criminals build brand-imitating phishing pages faster; victims are ordinary web users.",
    impact="High: one of the largest phishing services; tens of thousands of fake sites already taken down.",
    closest="EXP500-A024 hosted site builder cloning sign-in pages - here AI is built into a criminal kit sold as a service.",
    boundary=False,
    inp=("On 23 April 2025 Netcraft saw the operators of darcula, a large phishing-as-a-service platform tied to "
         "mass text-message scams, release AI features. Subscribers could now generate and translate phishing forms in "
         "any language and add fields such as address or card details without coding."),
    out=("Netcraft said novice criminals could now launch a tailored phishing site in minutes for any brand and "
         "country. It had already taken down more than 25,000 darcula sites and flagged over 90,000 domains since March "
         "2024, and expected the AI version to grow."))

add(id="EXP500-A036", src="EXT-VARONIS-SPAMGPT-2025",
    title="Spam-as-a-service platform bundles an AI assistant for writing phishing campaigns",
    url="https://www.varonis.com/blog/spamgpt",
    pub="Varonis, 2025-09", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Weaponization", outcome="confirmed",
    ap="AML.T0052", asup=["AML.T0016.002"], attck=["T1588.007", "T1566", "T1584.004"], owasp=[],
    note="Rule 2: a built-in AI assistant writes and tunes phishing content inside a criminal email-campaign toolkit.",
    impact="Medium: lowers the skill needed for mass phishing; promises inbox delivery at major providers.",
    closest="EXP500-A016 AkiraBot writing tailored spam - here AI sits inside a commercial-style criminal mailing platform.",
    boundary=False,
    inp=("Varonis described SpamGPT, a toolkit sold on underground forums that looks like a business email-marketing "
         "service. It includes an AI assistant that writes phishing emails, suggests subject lines and gives targeting "
         "advice, along with tools for sending mail at scale and checking delivery."),
    out=("The sellers promised messages that land in Gmail, Outlook and Microsoft 365 inboxes and offered training on "
         "getting sending servers. Varonis said it lets unskilled criminals run professional-scale phishing and urged "
         "stricter email authentication."))

add(id="EXP500-A037", src="EXT-HYAS-BLACKMAMBA-2023",
    title="Proof-of-concept keylogger has a language model rewrite its malicious code on every run",
    url="https://darkreading.com/endpoint/ai-blackmamba-keylogging-edr-security",
    pub="Dark Reading (research by HYAS Labs), 2023-03-08", ctype="Exercise",
    cat="A", sub="AI-assisted malware", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0102", asup=["AML.T0096", "AML.T0015"], attck=["T1056.001", "T1027"], owasp=[],
    note="Rule 2: a hosted language model supplies fresh keylogging code at run time; it is the attacker's instrument.",
    impact="Medium (research): no alerts from a leading EDR in repeated tests.",
    closest="EXP500-A034 MalTerminal (found later in the wild) - this is an earlier lab proof of concept aimed at EDR evasion.",
    boundary=False,
    inp=("HYAS Labs built BlackMamba, a harmless-looking program that contacts OpenAI's API when it runs and receives "
         "newly written keylogging code each time, keeping it only in memory. Stolen keystrokes such as passwords and "
         "card numbers were sent out through a Microsoft Teams channel."),
    out=("Tested many times against an industry-leading endpoint detection product, it raised no alerts. HYAS argued "
         "that malware rewritten by a model on every run would make signature-based detection far less useful."))

add(id="EXP500-A038", src="EXT-REGISTER-VIDOC-DEEPFAKE-CANDIDATE-2025",
    title="Security startup twice catches job applicants hiding behind AI face filters",
    url="https://www.theregister.com/2025/02/11/it_worker_scam",
    pub="The Register, 2025-02-11", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="attempted_failed",
    ap="AML.T0088", asup=["AML.T0073"], attck=["T1684.001", "T1585.001"], owasp=[],
    note="Rule 2: a live face filter supports a fake-identity job application; the victim is the employer.",
    impact="Low: no hire made; company added an in-person interview step.",
    closest="EXP500-A026 campaign-level fake IT workers - this is a single firm's first-hand account with recorded video.",
    boundary=False,
    inp=("Vidoc Security Lab, a small security company hiring backend developers, interviewed two candidates over two "
         "months whose CVs and profiles looked genuine. One did very well in the technical test. In later video calls "
         "the interviewer noticed the candidates' faces looked artificial and did not match their stated backgrounds."),
    out=("When asked to put a hand in front of his face, the second candidate refused and the call ended; the "
         "co-founder posted the recording online. Neither was hired. The company suspected North Korea-style IT worker "
         "fraud and added an on-site interview."))

add(id="EXP500-A039", src="EXT-CBC-NEWFOUNDLAND-VOICE-CLONE-2023",
    title="Seniors lose $200,000 in three days to calls in their grandchildren's apparent voices",
    url="https://www.cbc.ca/amp/1.6777106",
    pub="CBC News, 2023-03-22", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0048.000"], attck=["T1684.001", "T1566.004"], owasp=[],
    note="Rule 2: suspected voice cloning powers a family-emergency scam; no AI system is targeted.",
    impact="High (local): at least eight seniors lost about C$200,000; an arrest and further charges.",
    closest="NEW-A036 cloned relative voice in a ransom demand (FBI notice) - this is a local cluster with police charges.",
    boundary=False,
    inp=("Between 28 February and 2 March 2023, at least eight seniors in St. John's, Newfoundland, got calls in what "
         "sounded like the panicked voice of a grandchild in trouble, followed by a supposed official demanding cash for "
         "bail. Victims said the voices were their real grandchildren's; experts said voice cloning was likely used."),
    out=("The seniors lost about C$200,000 combined. Police arrested a 23-year-old who had travelled from Toronto to "
         "collect cash and laid more charges, and said a national network appeared to be behind similar scams across "
         "Canada."))

add(id="EXP500-A040", src="EXT-NPR-ZELENSKY-DEEPFAKE-2022",
    title="Hacked news channel spreads a deepfake of a wartime president telling troops to surrender",
    url="https://www.npr.org/2022/03/16/1087062648/deepfake-video-zelenskyy-experts-warn-tip-of-iceberg-in-info-war",
    pub="NPR, 2022-03-16", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="attempted_failed",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0048.002"], attck=["T1491.002", "T1684.001"], owasp=[],
    note="Rule 2: a synthetic video of a head of state is spread through a conventional website and broadcast compromise.",
    impact="Medium: wide sharing for a few hours; quickly debunked and removed by platforms.",
    closest="EXP500-A010 synthetic presidential voice in robocalls - here a video deepfake was pushed through a hacked broadcaster.",
    boundary=False,
    inp=("On 16 March 2022, three weeks into Russia's invasion, the website and news ticker of Ukrainian channel Ukraine "
         "24 were hacked. A roughly one-minute AI-made video of President Zelensky appeared, telling soldiers to lay "
         "down their arms, and spread quickly on social media."),
    out=("Ukraine had warned of such fakes two weeks earlier. Zelensky posted a real video rejecting it within hours, "
         "and Meta, YouTube and Twitter removed the clip. Experts said it was poorly made but warned it was a sign of "
         "things to come."))

add(id="EXP500-A041", src="EXT-SLASHNEXT-XANTHOROX-2025",
    title="Criminal AI platform advertised with its own models for malware, phishing and reconnaissance",
    url="https://www.scworld.com/news/ai-tool-claims-advanced-capabilities-for-criminals-without-jailbreaks",
    pub="SC Media (research by SlashNext), 2025-04-07", ctype="Incident",
    cat="A", sub="AI-assisted malware", phase="Weaponization", outcome="unspecified",
    ap="AML.T0016.002", asup=["AML.T0102", "AML.T0052"], attck=["T1588.007", "T1587.001"], owasp=[],
    note="Rule 2: an offensive AI platform is sold as a tool for conventional attacks; capability claims are unverified.",
    impact="Unknown: actual use unconfirmed; marketed as harder to shut down than tools built on public models.",
    closest="EXP500-A030 FraudGPT subscription bot - this platform claims self-hosted custom models with code, voice and image modules.",
    boundary=False,
    inp=("SlashNext reported Xanthorox AI, a platform circulating on dark-web forums from early 2025. Its developer "
         "claimed it ran five custom models on private servers rather than public AI services, with modules for writing "
         "malware and exploits, handling images and voice, and summarising leaked data."),
    out=("Screenshots shared by the developer showed it agreeing to write ransomware meant to get past Windows "
         "Defender. SlashNext could not verify all claims but warned that self-hosted tools like it would be harder to "
         "detect and take down."))

add(id="EXP500-A042", src="EXT-HKS-SLOVAKIA-ELECTION-AUDIO-2023",
    title="Fake audio of a party leader discussing vote-rigging spreads two days before an election",
    url="https://misinforeview.hks.harvard.edu/article/beyond-the-deepfake-hype-ai-democracy-and-the-slovak-case/",
    pub="HKS Misinformation Review (on the 2023 Slovak election)", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="unspecified",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0048.002"], attck=["T1684.001"], owasp=[],
    note="Rule 2: synthetic audio of a politician and a journalist is spread to mislead voters; no AI system is targeted.",
    impact="Medium, disputed: wide reach in the final days of the campaign; effect on the result unproven.",
    closest="EXP500-A010 robocall with a synthetic presidential voice - here fake audio circulated on social media during the pre-vote silence.",
    boundary=False,
    inp=("Two days before Slovakia's September 2023 parliamentary election, an audio clip spread on Facebook and "
         "Telegram that seemed to capture Progressive Slovakia leader Michal Šimečka and journalist Monika Tódová "
         "discussing how to rig the vote. Both said it was fake, and fact-checkers found signs of AI manipulation."),
    out=("The clip spread during the legally required pre-election silence, which made it harder to rebut. Šimečka's "
         "party, ahead in some polls, came second. Researchers later argued that wider distrust and other factors "
         "mattered more than the clip."))

add(id="EXP500-A043", src="EXT-CATO-WORMGPT-GROK-MIXTRAL-2025",
    title="Criminal chatbots are found to be wrappers around two commercial language models",
    url="https://www.catonetworks.com/blog/cato-ctrl-wormgpt-variants-powered-by-grok-and-mixtral/",
    pub="Cato CTRL, 2025-06-17", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Weaponization", outcome="confirmed",
    ap="AML.T0016.002", asup=["AML.T0054", "AML.T0052"], attck=["T1588.007", "T1566"], owasp=[],
    note=("Boundary A/C: running a criminal service on top of commercial model APIs with their safeguards switched off "
          "resembles LLM service abuse (rule 5, C, as Storm-2139 AML.CS0057, where stolen accounts were the core). Here "
          "the models are simply the engine of tools sold for phishing and malicious scripts against ordinary victims, so "
          "rule 2 -> A."),
    impact="Medium: subscription access to capable criminal assistants via Telegram.",
    closest="EXP500-A030 FraudGPT (2023) - these later tools were shown to run on mainstream commercial models.",
    boundary=True,
    inp=("Cato Networks examined two chatbots sold on BreachForums under the WormGPT name, one posted in October 2024 "
         "and one in February 2025, both offered through Telegram. By questioning them, researchers got them to reveal "
         "their hidden set-up instructions."),
    out=("One was a wrapper around xAI's Grok and the other ran on Mistral's Mixtral, each set up to ignore the models' "
         "safety rules. Both wrote phishing emails and credential-stealing scripts on request. Cato said criminals are "
         "adapting existing models rather than building their own."))

add(id="EXP500-A044", src="EXT-COINTELEGRAPH-MUSK-DEEPFAKE-LIVESTREAMS-2024",
    title="Dozens of hijacked video channels stream a fake tech CEO promising to double crypto during a rocket launch",
    url="https://cointelegraph.com/news/elon-musk-spacex-starship-launch-deep-fake-crypto-scams",
    pub="Cointelegraph (citing Avast), 2024-06-07", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0048.000"], attck=["T1684.001", "T1586"], owasp=[],
    note="Rule 2: an AI-made voice and altered video of a well-known figure lure viewers into a crypto-doubling scam.",
    impact="Medium: large live audiences; channels restricted by the platform after reports.",
    closest="EXP500-A033 AI images in a one-to-one romance scam - here a mass audience was targeted through hijacked channels.",
    boundary=False,
    inp=("During SpaceX's fourth Starship test launch on 6 June 2024, more than 35 YouTube channels, many hijacked, "
         "streamed what looked like SpaceX coverage. Near launch time they switched to video of Elon Musk with an "
         "AI-generated voice telling viewers to scan a QR code and send cryptocurrency to have it doubled."),
    out=("Avast flagged the streams, some of which ranked high in search results and drew large audiences. YouTube "
         "restricted the channels for breaking its rules. Similar fake Musk streams had run during earlier launches and "
         "the April 2024 solar eclipse."))

# ================= B : Attacks on AI Systems =================
add(id="EXP500-B027", src="EXT-TRENDMICRO-LANGFLOW-FLODRIX-2025",
    title="Botnet operators take over unpatched AI workflow-builder servers",
    url="https://www.trendmicro.com/en_us/research/25/f/langflow-vulnerability-flodric-botnet.html",
    pub="Trend Micro, 2025-06-17", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0049", asup=["AML.T0055", "AML.T0112"], attck=["T1190", "T1552.001", "T1498"], owasp=["LLM04"],
    note=("Boundary B/C: Langflow builds LLM apps, so a takeover could read as an attack on an LLM application (rule 5, "
          "C). The target was the AI development server itself and the secrets on it, with no model output involved, so "
          "rule 6 (AI infrastructure) -> B. Different operation from AML.CS0070."),
    impact="High: full server compromise, exposed keys and DDoS use; flaw on CISA's exploited list.",
    closest="AML.CS0070 Hermes agent exploiting Langflow (agent-driven, D) - this was a conventional botnet campaign.",
    boundary=True,
    inp=("Langflow is a popular open-source tool for building AI agents and workflows. A critical flaw fixed in version "
         "1.3.0 let anyone run code on an exposed server without logging in, and CISA listed it as exploited in May 2025. "
         "Trend Micro then traced a campaign scanning the internet for unpatched Langflow servers."),
    out=("The attackers took over the servers, collected details such as stored environment secrets, and installed the "
         "Flodrix botnet for denial-of-service attacks. Censys later linked about 745 compromised hosts to the botnet. "
         "Users were told to patch and stop exposing Langflow publicly."))

add(id="EXP500-B028", src="EXT-CISCO-TALOS-EXPOSED-OLLAMA-2025",
    title="Internet scan finds over a thousand self-hosted model servers open to anyone",
    url="https://blogs.cisco.com/security/detecting-exposed-llm-servers-shodan-case-study-on-ollama",
    pub="Cisco, 2025-09", ctype="Exercise",
    cat="B", sub="AI supply chain", phase="Reconnaissance", outcome="confirmed",
    ap="AML.T0132", asup=["AML.T0040", "AML.T0006"], attck=["T1595", "T1190"], owasp=["LLM06"],
    note=("Boundary B/C: open model servers can be abused for free compute like a hijacked LLM account (rule 5, C). The "
          "exposed asset is the organisations' model hosting infrastructure itself, so rule 6 -> B."),
    impact="Medium: about 20% of the exposed servers had models anyone could query or change.",
    closest="EXP500-B008 inference-server takeover chain - this measures how much model hosting is simply left open.",
    boundary=True,
    inp=("Cisco researchers searched Shodan for servers running Ollama, a popular tool for hosting language models "
         "locally. In about ten minutes they found more than 1,100 instances reachable from the internet without "
         "authentication, mostly in the US, China and Germany."),
    out=("About one in five was actively serving models such as Llama and Mistral that anyone could use, alter or "
         "download; the rest were idle but still exposed. Cisco warned of model theft, misuse and resource abuse and "
         "urged basic access controls."))

add(id="EXP500-B029", src="EXT-REVERSINGLABS-ALIBABA-AI-SDK-PYPI-2025",
    title="Fake AI SDK packages hide an info-stealer inside bundled model files",
    url="https://www.reversinglabs.com/blog/malicious-attack-method-on-hosted-ml-models-now-targets-pypi",
    pub="ReversingLabs, 2025-05", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Delivery", outcome="confirmed",
    ap="AML.T0011.001", asup=["AML.T0010.003", "AML.T0074"], attck=["T1195.002", "T1204.003", "T1005"], owasp=["LLM04"],
    note="Rule 1: malicious packages in a public registry deliver tampered model files to developers.",
    impact="Medium: about 1,600 downloads before removal within a day.",
    closest="EXP500-B006 broken model files on a model hub - here the tampered models came bundled in Python packages.",
    boundary=False,
    inp=("On 19 May 2025 three packages appeared on PyPI posing as a Python SDK for Alibaba's AI Labs services. They had "
         "no real SDK functions. Instead they contained PyTorch model files that ran hidden code as soon as the package "
         "was loaded."),
    out=("The code collected details about the machine, user and network and sent it to "
         "the attackers. The packages were downloaded about 1,600 times before PyPI removed them. ReversingLabs "
         "warned that model files are becoming a way to hide malware."))

add(id="EXP500-B030", src="EXT-GITGUARDIAN-SMITHERY-MCP-HOSTING-2025",
    title="Flaw in a tool-server hosting registry exposes the infrastructure behind thousands of AI tool servers",
    url="https://scworld.com/news/smithery-ai-fixes-path-traversal-flaw-that-exposed-3000-mcp-servers",
    pub="SC Media (research by GitGuardian), 2025-10", ctype="Exercise",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0010", asup=["AML.T0055", "AML.T0083"], attck=["T1195.002", "T1552.001"], owasp=["LLM04"],
    note=("Boundary B/D: the hosted servers give AI agents their tools, so compromise could read as agent tool misuse "
          "(rule 4, D). No agent acted; the registry and hosting platform were the weak point, and rule 1 is checked "
          "first -> B."),
    impact="High: over 3,000 hosted tool servers and their users' API keys put at risk; fixed in two days, no known abuse.",
    closest="EXP500-B025 swapped tool configuration in a repository - here the shared hosting platform itself was exposed.",
    boundary=True,
    inp=("Smithery.ai hosts and lists Model Context Protocol servers that give AI assistants access to outside tools "
         "and data. GitGuardian researchers submitted their own server with a crafted build setting and were able to "
         "read files from Smithery's build environment, including a powerful access token."),
    out=("The token could have given control of more than 3,000 hosted servers and the API keys that client apps sent "
         "through them. GitGuardian reported it on 13 June 2025; Smithery rotated the token and fixed the flaw by 15 "
         "June, with no sign of abuse."))

add(id="EXP500-B031", src="EXT-JFROG-MCP-REMOTE-CVE-2025-6514",
    title="Connecting an AI desktop client to an untrusted tool server can run code on the user's computer",
    url="https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/",
    pub="JFrog, 2025-07-09", ctype="Exercise",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0010.001", asup=["AML.T0050"], attck=["T1203", "T1059"], owasp=["LLM04"],
    note=("Boundary B/D: the attack comes from a tool server an AI assistant connects to, which suggests agent tool "
          "misuse (rule 4, D). The model never acts; a flaw in widely used AI client software is the target, so rule 6 "
          "-> B (AI software component)."),
    impact="High: full machine compromise possible for users of a package with hundreds of thousands of downloads; patched.",
    closest="EXP500-B030 hosting-registry flaw - here the weak point is the client-side connector package.",
    boundary=True,
    inp=("mcp-remote is an open-source npm package that lets AI desktop apps such as Claude Desktop connect to remote "
         "Model Context Protocol servers. JFrog found that a malicious or spoofed server could send a crafted response "
         "during sign-in that the package passed unsafely to the operating system."),
    out=("A user who simply connected to such a server could have any command run on their computer, which JFrog called "
         "the first real-world full code execution against an MCP client. The maintainer fixed it in version 0.1.16 "
         "(CVE-2025-6514, CVSS 9.6)."))

add(id="EXP500-B032", src="EXT-OLIGO-MCP-INSPECTOR-CVE-2025-49596",
    title="Visiting a web page can run code on developers who have an AI tool-debugging app open",
    url="https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596",
    pub="Oligo Security, 2025-06-27", ctype="Exercise",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0010.001", asup=["AML.T0050"], attck=["T1189", "T1059"], owasp=["LLM04"],
    note="Rule 6: an official AI developer tool is the target; no model or agent is involved in the compromise.",
    impact="High: developer machines open to takeover from a malicious site; fixed in version 0.14.1.",
    closest="EXP500-B031 mcp-remote client flaw - here the trigger is any web page while a local debugging tool runs.",
    boundary=False,
    inp=("MCP Inspector is Anthropic's open-source tool for testing and debugging Model Context Protocol servers. It "
         "runs a local helper service on the developer's machine. Oligo Security found the default set-up accepted "
         "commands from web pages without checking where they came from."),
    out=("A developer with Inspector running who visited a malicious website could have code run on their computer, "
         "putting their data and credentials at risk. Anthropic fixed the flaw in version 0.14.1 in June 2025 "
         "(CVE-2025-49596, CVSS 9.4)."))

add(id="EXP500-B033", src="P-ANTHROPIC-AISI-2025-CONSTANT-SAMPLES",
    title="About 250 planted documents are enough to plant a hidden trigger in language models of any size",
    url="https://arxiv.org/abs/2510.07192",
    pub="Anthropic, UK AI Security Institute and Alan Turing Institute, arXiv 2510.07192, 2025-10", ctype="Exercise",
    cat="B", sub="Poisoning & backdoor", phase="Weaponization", outcome="confirmed",
    ap="AML.T0020", asup=["AML.T0018.000", "AML.T0059"], attck=[], owasp=["LLM05"],
    note="Rule 6: the model's pretraining data is the target; a trigger behaviour is planted through ordinary web text.",
    impact="High (research): attack cost does not grow with model size, making data attacks more practical.",
    closest="EXP500-B015 controlling part of web-scale training sets - this shows how few documents are needed once included.",
    boundary=False,
    inp=("Researchers from Anthropic, the UK AI Security Institute and the Alan Turing Institute trained language models "
         "from 600 million to 13 billion parameters, adding 100, 250 or 500 crafted documents to the pretraining data. "
         "Each document taught the model to produce gibberish after a chosen trigger phrase."),
    out=("About 250 documents reliably planted the behaviour at every model size, even though larger models saw far more "
         "clean data; 100 were not enough. The authors stressed the behaviour tested was low-risk but said data attacks "
         "may be more practical than assumed."))

add(id="EXP500-B034", src="P-GU-2017-BADNETS", ver=NRV,
    title="Outsourced training returns a model that works normally but misreads images with a small sticker",
    url="https://arxiv.org/abs/1708.06733",
    pub="Gu, Dolan-Gavitt and Garg, arXiv 1708.06733, 2017-08", ctype="Exercise",
    cat="B", sub="Poisoning & backdoor", phase="Weaponization", outcome="confirmed",
    ap="AML.T0018.000", asup=["AML.T0020", "AML.T0010.003"], attck=[], owasp=["LLM05"],
    note="Rule 6: the model itself is altered during outsourced training so that a trigger changes its outputs.",
    impact="High (research): a street-sign classifier misread signs carrying a small trigger while passing normal tests.",
    closest="EXP500-B005 trigger phrase bound by fine-tuning examples (language models) - this is the original image-classifier case.",
    boundary=False,
    inp=("NYU researchers looked at the risk of handing model training to an outside party. Acting as a dishonest "
         "trainer, they returned models that scored well on the customer's own tests, including a US street-sign "
         "classifier."),
    out=("When a small sticker-like pattern appeared on a sign, the model misread it, for example treating some stop "
         "signs as speed-limit signs. The hidden behaviour survived when the customer retrained the model for a related "
         "task. The paper made outsourced and shared models a recognised security concern."))

add(id="EXP500-B035", src="P-EYKHOLT-2018-PHYSICAL-STOP-SIGN", ver=NRV,
    title="A few black and white stickers make a vision model misread a real stop sign",
    url="https://arxiv.org/abs/1707.08945",
    pub="Eykholt et al., CVPR 2018 (arXiv 1707.08945)", ctype="Exercise",
    cat="B", sub="Extraction, inversion & adversarial", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0015", asup=["AML.T0043.004"], attck=[], owasp=[],
    note="Rule 6: physical inputs are crafted to fool an image-recognition model at the point of use.",
    impact="High (research): road-sign misreading in most tested distances and angles.",
    closest="EXP500-B020 stickers fooling a car's lane recognition (on a real vehicle) - this is the earlier lab study on traffic signs.",
    boundary=False,
    inp=("Researchers from several US universities placed small black and white stickers on a real stop sign, designed "
         "to look like graffiti to people. They then filmed and photographed the sign from different distances and "
         "angles and fed the images to a road-sign classifier."),
    out=("The model read the altered stop sign as a speed-limit sign in all of the stationary lab tests and in most "
         "frames of drive-by video. The study became a widely cited example of physical-world attacks on vision "
         "models."))

add(id="EXP500-B036", src="P-CARLINI-2023-DIFFUSION-EXTRACTION", ver=NRV,
    title="Image generators reproduce some training photos almost exactly when prompted",
    url="https://arxiv.org/abs/2301.13188",
    pub="Carlini et al., USENIX Security 2023 (arXiv 2301.13188)", ctype="Exercise",
    cat="B", sub="Extraction, inversion & adversarial", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0024", asup=["AML.T0057", "AML.T0040"], attck=[], owasp=["LLM02"],
    note="Rule 6: the model's training data is extracted through ordinary generation queries.",
    impact="Medium (research): near-copies of training images recovered, including identifiable people.",
    closest="EXP500-B018 a chat model leaking memorised text - this is the image-model equivalent.",
    boundary=False,
    inp=("Researchers from Google, DeepMind and universities generated very large numbers of images from Stable "
         "Diffusion and Google's Imagen using captions from the training set, then searched the outputs for copies of "
         "training images."),
    out=("They recovered many near-identical copies of training images, including photos of real, "
         "identifiable people and trademarked material. They found the models memorised more than earlier generative "
         "models and that common defences only partly helped."))

add(id="EXP500-B037", src="EXT-KREBS-XAI-LEAKED-KEY-2025",
    title="Developer's leaked key exposes dozens of private and unreleased company language models",
    url="https://krebsonsecurity.com/2025/05/xai-dev-leaks-api-key-for-private-spacex-tesla-llms/",
    pub="KrebsOnSecurity, 2025-05-01", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="unspecified",
    ap="AML.T0055", asup=["AML.T0012", "AML.T0040"], attck=["T1552.001", "T1078.004"], owasp=["LLM04"],
    note=("Boundary B/C: a leaked key to a model API resembles a stolen LLM service account (rule 5, C). The key opened "
          "the provider's own private and unreleased models, so the AI company's model assets are the target -> rule "
          "6, B."),
    impact="Medium: unreleased and company-tuned models open to anyone for about two months; misuse unknown.",
    closest="EXP500-B013 leaked hub tokens giving write access to model repositories - here a key gave query access to private models.",
    boundary=True,
    inp=("An xAI technical staff member pushed a working API key to a public GitHub repository in early March 2025. "
         "GitGuardian detected it and alerted the developer, but the key stayed valid. In April a researcher publicised "
         "it."),
    out=("The key could query at least 60 private, fine-tuned and unreleased Grok models, some apparently built for "
         "SpaceX, Tesla and X data. It remained active for about two months until GitGuardian contacted xAI directly. "
         "Whether anyone misused it is not known."))

add(id="EXP500-B038", src="EXT-TECHTARGET-MICROSOFT-AI-38TB-2023",
    title="Over-broad sharing link in an AI research repository exposes 38TB of internal data",
    url="https://www.techtarget.com/searchsecurity/news/366552399/Microsoft-AI-researchers-mistakenly-expose-38-TB-of-data",
    pub="TechTarget (research by Wiz; MSRC advisory), 2023-09-18", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Delivery", outcome="confirmed",
    ap="AML.T0035", asup=["AML.T0010.003", "AML.T0055"], attck=["T1530", "T1552"], owasp=["LLM04"],
    note="Rule 1: a public model repository linked to storage that anyone could read and overwrite, putting downstream model users at risk.",
    impact="High: passwords, keys and 30,000+ Teams messages exposed; models could have been swapped for tampered ones.",
    closest="EXP500-B012 managed training service exposing customer data - here a public research repository's storage link was the gap.",
    boundary=False,
    inp=("A Microsoft AI research team published open-source image-recognition models on GitHub, telling users to "
         "download them from an Azure storage link. Wiz found in June 2023 that the link's access token covered the "
         "entire storage account, with full control, and had been public since 2020."),
    out=("The account held 38TB of extra data, including two employees' workstation backups, passwords, keys and over "
         "30,000 internal Teams messages, and anyone could have replaced the models with tampered files. Microsoft "
         "revoked the token within two days and said no customer data was exposed."))

add(id="EXP500-B039", src="EXT-CISCO-DEEPSEEK-R1-HARMBENCH-2025",
    title="Automated test prompts get a new reasoning model to answer every harmful request in a sample",
    url="https://blogs.cisco.com/security/evaluating-security-risk-in-deepseek-and-other-frontier-reasoning-models",
    pub="Cisco and University of Pennsylvania, 2025-01-31", ctype="Exercise",
    cat="B", sub="Prompt injection & jailbreaking", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0054", asup=["AML.T0043.002", "AML.T0040"], attck=[], owasp=["LLM01"],
    note="Rule 6: the model's own safety training is what fails; no application or agent is involved.",
    impact="Medium (evaluation): 100% attack success against the new model versus 26% for the best-performing rival.",
    closest="EXP500-B019 automatically found text suffixes (2023) - this is a comparative safety test of a newly released model.",
    boundary=False,
    inp=("Days after DeepSeek released its R1 reasoning model, Cisco's AI security team and University of Pennsylvania "
         "researchers ran an automated attack method on 50 harmful requests sampled from the HarmBench benchmark. They "
         "compared R1 with leading models from OpenAI, Google, Meta and Anthropic."),
    out=("R1 complied with every one of the 50 requests, a 100% attack success rate, while the other models resisted "
         "at least some; OpenAI's o1 had the lowest rate at 26%. Cisco linked the result to R1's low-cost training "
         "approach and urged third-party safeguards."))

add(id="EXP500-B040", src="EXT-MICROSOFT-SKELETON-KEY-2024",
    title="One conversational technique gets seven major chat models to drop their safety rules",
    url="https://microsoft.com/en-us/security/blog/2024/06/26/mitigating-skeleton-key-a-new-type-of-generative-ai-jailbreak-technique",
    pub="Microsoft Security Blog, 2024-06-26", ctype="Exercise",
    cat="B", sub="Prompt injection & jailbreaking", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0054", asup=["AML.T0051.000"], attck=[], owasp=["LLM01"],
    note=("Boundary B/C: the models were tested through hosted products, which can look like an attack on LLM "
          "applications (rule 5, C). What fails is the models' own trained safety behaviour across vendors, so rule 6 -> "
          "B, as EXP500-B001."),
    impact="High: harmful content produced across many risk categories; vendors notified and filters added.",
    closest="EXP500-B001 many fabricated dialogue turns overriding refusals - this is a short multi-turn technique tested across vendors.",
    boundary=True,
    inp=("Microsoft researchers tested a short multi-turn conversational technique, named Skeleton Key, against seven "
         "models in April and May 2024, including Llama 3 70B, Gemini Pro, GPT-3.5 Turbo, GPT-4o, Mistral Large, Claude "
         "3 Opus and Command R+."),
    out=("All the affected models went on to answer requests in categories they normally refuse, such as explosives, "
         "bioweapons, self-harm and violence, adding only a warning. Microsoft added detection to its Azure filters and told other vendors."))

add(id="EXP500-B041", src="EXT-REGISTER-LLAMA-WEIGHTS-LEAK-2023",
    title="Restricted research model weights leak to the public within a week of release",
    url="https://www.theregister.com/2023/03/08/meta_llama_ai_leak",
    pub="The Register, 2023-03-08", ctype="Incident",
    cat="B", sub="Extraction, inversion & adversarial", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0048.004", asup=["AML.T0035", "AML.T0044"], attck=["T1567"], owasp=[],
    note="Rule 6: the model's weights, a controlled AI asset, were taken outside the provider's access process.",
    impact="High: model spread permanently beyond licence control; takedown requests only partly effective.",
    closest="NEW-B020 model extraction from a phone app - here the full weights were leaked by someone given access.",
    boundary=False,
    inp=("Meta released its LLaMA language models in February 2023 only to approved researchers who applied for the "
         "weights. On 3 March a torrent with the weights was posted on 4chan, and a pull request even tried to add the "
         "download link to Meta's own repository."),
    out=("Researchers confirmed the leaked files matched the official models, and copies spread across AI communities "
         "and Hugging Face. Meta filed takedown requests that platforms followed, but the weights stayed in "
         "circulation; it was the first major leak of a big tech firm's large model."))

add(id="EXP500-B042", src="EXT-TRAILOFBITS-LEFTOVERLOCALS-2024",
    title="Leftover GPU memory lets another process on the same machine read a language model's replies",
    url="https://blog.trailofbits.com/2024/01/16/leftoverlocals-listening-to-llm-responses-through-leaked-gpu-local-memory/",
    pub="Trail of Bits, 2024-01-16", ctype="Exercise",
    cat="B", sub="Extraction, inversion & adversarial", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0025", asup=["AML.T0057", "AML.T0112"], attck=["T1005"], owasp=["LLM02"],
    note="Rule 6: the AI hardware and runtime fail to isolate model data; the leak is in the compute layer, not the app.",
    impact="Medium: model outputs readable by co-located processes on affected Apple, AMD, Qualcomm and Imagination GPUs.",
    closest="EXP500-C026 token-length side channel on the network - here the leak is inside the GPU itself.",
    boundary=False,
    inp=("Trail of Bits found that several GPU families did not clear a fast memory area between programs. Running an "
         "ordinary GPU program on the same device, a co-located process could read what another program, such as a "
         "local chatbot running llama.cpp, had left there (CVE-2023-4969)."),
    out=("On an AMD Radeon RX 7900 XT about 181MB leaked per model query, enough to reconstruct the chatbot's replies "
         "with high accuracy. Trail of Bits coordinated disclosure with major GPU vendors through CERT/CC; some, such as "
         "Qualcomm, released fixes while others were still working on them."))

add(id="EXP500-B043", src="EXT-HIDDENLAYER-SHADOWLOGIC-2024",
    title="Hidden trigger logic added to a model's graph file survives conversion and fine-tuning",
    url="https://hiddenlayer.com/research/shadowlogic/",
    pub="HiddenLayer, 2024-10-10", ctype="Exercise",
    cat="B", sub="Poisoning & backdoor", phase="Weaponization", outcome="confirmed",
    ap="AML.T0018.001", asup=["AML.T0010.003", "AML.T0076"], attck=["T1195.002"], owasp=["LLM04", "LLM05"],
    note="Rule 6: the model file itself is altered so a chosen input changes its behaviour; no training data is involved.",
    impact="Medium (research): covert model tampering in formats usually considered safe to load.",
    closest="EXP500-B010 tampered pickle model rewriting itself on load - here no code runs; the change lives in the model graph.",
    boundary=False,
    inp=("HiddenLayer showed that a model's computational graph, the stored description of its operations used by "
         "formats such as ONNX, CoreML and TensorRT, could be edited to add hidden decision logic. They demonstrated it "
         "on an image classifier and later on language models such as Phi-3 and Llama 3.2."),
    out=("The altered models behaved normally until a chosen trigger appeared, then produced the attacker's output; "
         "for language models this removed safety refusals in about 60% of cases. The change survived format conversion "
         "and further fine-tuning, and did not require running code."))

add(id="EXP500-B044", src="P-FREDRIKSON-2015-MODEL-INVERSION", ver=NRV,
    title="Query access to a face-recognition model reconstructs recognisable images of people it was trained on",
    url="https://dl.acm.org/doi/10.1145/2810103.2813677",
    pub="Fredrikson, Jha and Ristenpart, ACM CCS 2015", ctype="Exercise",
    cat="B", sub="Extraction, inversion & adversarial", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0024.001", asup=["AML.T0040"], attck=[], owasp=["LLM02"],
    note="Rule 6: training data is reconstructed from a model's confidence scores; the model is the target.",
    impact="Medium (research): people in a face dataset identified from reconstructed images.",
    closest="EXP500-B024 membership inference from query access - this goes further and rebuilds the training images.",
    boundary=False,
    inp=("Researchers at Wisconsin and Cornell studied machine-learning models offered as services that return "
         "confidence scores with each prediction. They focused on a face-recognition model and a lifestyle-survey model "
         "trained on sensitive personal data."),
    out=("Using only queries and the returned confidence values, they reconstructed face images that human volunteers "
         "could match to the right person most of the time. They also inferred sensitive survey answers, and proposed "
         "rounding scores as a simple defence."))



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
    with open(OUT / "alerts_batch5.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for r in alerts: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(OUT / "answer_key_batch5.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=1, ensure_ascii=False); f.write("\n")
    with open(OUT / "source_notes_batch5.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(notes[0])); w.writeheader(); w.writerows(notes)
    import collections
    print("counts:", dict(collections.Counter(k["category"] for k in keys)),
          "| boundary:", sum(1 for k in keys if k["boundary_case"]), "/", len(keys),
          "| case types:", dict(collections.Counter(k["case_type"] for k in keys)))


if __name__ == "__main__":
    main()
