"""Build batch 7 of exp500 (Stage 2, increment 6). No API.
Writes alerts_batch7.jsonl, answer_key_batch7.json, source_notes_batch7.csv in OUT.
Field layout copied from build_batch6.py; optional na=True sets non_adversarial.
Batch 7 = A and B only (A045-A064, B045-B064). New rule from batch 7: no single author or
vendor above about 5 alerts across the whole set (135 + new).
Every framework ID is checked against mapper/data/framework_reference_data.json before writing.
"""
import csv, json, sys
from pathlib import Path

OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
NULLS = {"detector": None, "confidence": None, "category": None, "lifecycle_phase": None,
         "attck_technique": None, "atlas_technique": None, "owasp_category": None,
         "classification_confidence": None, "rationale": None, "system_prompt_version": None, "probe_id": None}
A = []
def add(**k): A.append(k)  # optional ver=NRV for well-known sources cited without a fresh search
NRV = "not re-verified this session"

# ================= A : AI as the attacker's instrument =================
add(id="EXP500-A045", src="EXT-PBS-RUBIO-VOICE-IMPERSONATION-2025",
    title="Cloned voice of the US Secretary of State left on Signal for foreign ministers and officials",
    url="https://www.pbs.org/newshour/nation/ai-tech-used-to-impersonate-rubio-in-messages-to-foreign-and-u-s-officials",
    pub="PBS NewsHour / AP, 2025-07", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="unspecified",
    ap="AML.T0088", asup=["AML.T0073", "AML.T0052.001"], attck=["T1684.001", "T1585.001"], owasp=[],
    note="Rule 2: generated voice and text impersonate a senior official; AI is only the impostor's tool.",
    impact="Medium: attempted access to information or accounts of senior officials; no reported success.",
    closest="A004 cloned CEO voice for a payment - here the target is diplomatic contacts, not money.",
    boundary=False,
    inp=("Mid-June 2025 an impostor set up a Signal account with the display name 'Marco.Rubio@state.gov' and contacted "
         "at least three foreign ministers, a US governor and a member of Congress with text messages and voicemails "
         "made to sound like the Secretary of State."),
    out=("A State Department cable warned staff that the aim was likely to gain access to information or accounts. "
         "The department said it was investigating; no response from the targets was reported."))

add(id="EXP500-A046", src="EXT-COURTHOUSE-DESTEFANO-FAKE-KIDNAP-2023",
    title="Mother hears her daughter's cloned voice in a fake kidnapping ransom call",
    url="https://www.courthousenews.com/victim-of-ai-powered-ransom-scam-urges-congress-to-regulate-emerging-tech/",
    pub="Courthouse News, 2023-06 (Senate testimony)", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="partial",
    ap="AML.T0088", asup=["AML.T0048.000", "AML.T0073"], attck=["T1684.001"], owasp=[],
    note="Rule 2: a cloned voice is the instrument of an extortion call.",
    impact="Medium: severe distress; ransom demand of up to $1 million; no money paid.",
    closest="A004 cloned executive voice - here a family member's voice in a ransom call.",
    boundary=False,
    inp=("January 2023, Arizona: Jennifer DeStefano answered a call from an unknown number and heard what sounded "
         "exactly like her teenage daughter sobbing, followed by a man who said he had kidnapped her and demanded a "
         "ransom, first $1 million and then $50,000."),
    out=("Other parents reached her husband and confirmed the daughter was safe on a ski trip, so nothing was paid. "
         "She later told a Senate committee that the voice was an AI clone."))

add(id="EXP500-A047", src="EXT-HUNTRESS-BLUENOROFF-DEEPFAKE-ZOOM-2025",
    title="Deepfaked executives on a video call talk a crypto employee into installing Mac malware",
    url="https://www.bleepingcomputer.com/news/security/north-korean-hackers-deepfake-execs-in-zoom-call-to-spread-mac-malware/amp/",
    pub="BleepingComputer, 2025-06 (Huntress research)", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Delivery", outcome="confirmed",
    ap="AML.T0052.001", asup=["AML.T0088", "AML.T0073"], attck=["T1566.003", "T1204.002", "T1059.002"], owasp=[],
    note="Rule 2: deepfaked faces on a call are the lure for a conventional macOS intrusion.",
    impact="High: keylogger, screen recorder and crypto stealers installed on an employee's Mac.",
    closest="A027 deepfake Zoom CFO payment - here the call delivers malware rather than a transfer.",
    boundary=False,
    inp=("Huntress, June 2025: an employee of a cryptocurrency foundation was invited through Telegram to a Zoom meeting "
         "where deepfakes of the company's senior leaders appeared. Told his microphone was broken, he was sent a "
         "'Zoom extension' script to run."),
    out=("The script installed eight malicious programs on his Mac, including a keylogger, a screen recorder and "
         "crypto-wallet stealers. Huntress attributed the intrusion to North Korea's BlueNoroff group."))

add(id="EXP500-A048", src="EXT-ABNORMAL-GHOSTGPT-2025",
    title="Uncensored chatbot sold on Telegram writes phishing emails and malware for buyers",
    url="https://abnormal.ai/blog/ghostgpt-uncensored-ai-chatbot",
    pub="Abnormal Security, 2025-01", ctype="Incident",
    cat="A", sub="AI-assisted malware", phase="Weaponization", outcome="confirmed",
    ap="AML.T0016.002", asup=["AML.T0054", "AML.T0047"], attck=["T1588.007"], owasp=[],
    note=("Boundary A/B: the service likely wraps a language model with its safety rules removed, which could read as an "
          "attack on the model (rule 6, B). The harm is what buyers do with its output; rule 2 keeps AI-as-instrument in A "
          "even when the underlying model has been stripped of safeguards."),
    impact="Medium: lowers the skill needed for phishing and malware; no single victim named.",
    closest="NEW-A WormGPT-style criminal chatbots - GhostGPT is a newer service sold through Telegram.",
    boundary=True,
    inp=("Abnormal Security found GhostGPT, a chatbot sold through Telegram that answers requests mainstream assistants "
         "refuse and promises not to keep logs. It is advertised for writing malware, exploits and phishing emails."),
    out=("Asked by the researchers for a DocuSign-themed phishing email, it produced a convincing template at once. "
         "Abnormal said it most likely wraps an existing language model with its safety rules switched off."))

add(id="EXP500-A049", src="EXT-CHECKPOINT-VOIDLINK-2026",
    title="Cloud-focused Linux malware framework found to have been written largely by an AI coding agent",
    url="https://research.checkpoint.com/2026/voidlink",
    pub="Check Point Research, 2026-01", ctype="Incident",
    cat="A", sub="AI-assisted malware", phase="Weaponization", outcome="partial",
    ap="AML.T0016.002", asup=["AML.T0102"], attck=["T1587.001", "T1588.007"], owasp=[],
    note=("Boundary A/D: an agent with tools did the development work, which could suggest rule 4 (D). But the agent's "
          "output is the attacker's own weapon and no victim's agent is involved; rule 2 is checked first -> A."),
    impact="Medium: a mature framework built quickly by one developer; not yet seen used against victims.",
    closest="A037 run-time code from a hosted model - here the whole framework was produced with an AI agent.",
    boundary=True,
    inp=("Check Point Research analysed VoidLink, a modular Linux malware framework aimed at cloud and container "
         "hosts with dozens of plug-ins. Leaked development files showed planning documents, sprint schedules and code "
         "written with an AI coding agent."),
    out=("The researchers judged that one developer produced the framework in about a week with the agent's help. "
         "No infections had been seen; Check Point described it as built for future operations."))

add(id="EXP500-A050", src="EXT-AQUA-KOSKE-PANDA-IMAGES-2025",
    title="Linux cryptominer hidden in panda photos carries signs of AI-written code",
    url="https://www.aquasec.com/blog/ai-generated-malware-in-panda-image-hides-persistent-linux-threat/",
    pub="Aqua Nautilus, 2025-07", ctype="Incident",
    cat="A", sub="AI-assisted malware", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0016.002", asup=["AML.T0102"], attck=["T1027.003", "T1496.001", "T1014"], owasp=[],
    note="Rule 2: AI helped write the malware; the victims are ordinary Linux servers.",
    impact="Medium: CPU and GPU hijacked for mining across 18 cryptocurrencies; rootkit persistence.",
    closest="A037 AI-generated malware - here the payload is hidden in image files on a misconfigured server.",
    boundary=False,
    inp=("Aqua Nautilus, July 2025: attackers entered a misconfigured JupyterLab server and downloaded two harmless-"
         "looking panda pictures whose files had shell code and a rootkit appended. The scripts' structure and comments "
         "suggested they were written with a language model."),
    out=("The malware set up persistence, hid with a rootkit, fixed DNS and proxies, and chose the best of 18 "
         "cryptocurrencies to mine with the host's CPU and GPU."))

add(id="EXP500-A051", src="EXT-TRENDMICRO-TIKTOK-AI-VIDEOS-2025",
    title="Faceless AI-voiced short videos tell viewers to paste a command that installs stealers",
    url="https://www.trendmicro.com/en_gb/research/25/e/tiktok-videos-infostealers.html",
    pub="Trend Micro, 2025-05", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Delivery", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0016.002"], attck=["T1204.004", "T1059.001"], owasp=[],
    note="Rule 2: generated video and voice-over are the lure; viewers run the stealer themselves.",
    impact="High: Vidar and StealC stealers; one video reached about half a million views.",
    closest="A CloudSEK AI-persona video case (this batch) - here the platform is TikTok and the trick is a pasted command.",
    boundary=False,
    inp=("Trend Micro, May 2025: TikTok videos with no visible person and a likely AI-generated voice promised free "
         "activation of Windows, Microsoft Office or premium Spotify, telling viewers to open PowerShell and paste a "
         "short command."),
    out=("The command downloaded the Vidar or StealC information stealers. One video drew around 500,000 views, "
         "and the account published many near-identical clips."))

add(id="EXP500-A052", src="EXT-MALWAREBYTES-AI-WHITE-PAGES-2024",
    title="AI-made decoy websites help malicious search ads pass review and redirect real victims",
    url="https://www.malwarebytes.com/?p=122213",
    pub="Malwarebytes, 2024-12", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Delivery", outcome="confirmed",
    ap="AML.T0016.002", asup=["AML.T0074"], attck=["T1583.008", "T1036"], owasp=[],
    note="Rule 2: AI creates harmless-looking decoy pages so ad checks pass; real users are sent to phishing.",
    impact="Medium: Google ads for Securitas OneID and Parsec led users to credential phishing.",
    closest="A malvertising lures in earlier batches - here AI generates the cover page shown to reviewers.",
    boundary=False,
    inp=("Malwarebytes, December 2024: Google search ads for Securitas OneID and for the Parsec remote-desktop tool "
         "pointed to 'white pages', decoy websites with AI-generated text, people and images that look harmless to "
         "ad reviewers and scanners."),
    out=("Real visitors who clicked the ads were redirected to phishing pages instead. Malwarebytes reported the "
         "ads to Google."))

add(id="EXP500-A053", src="EXT-GUARDIO-LOVABLE-VIBESCAMMING-2025",
    title="App-building AI produces and hosts a full credential-phishing site on request",
    url="https://thehackernews.com/2025/04/lovable-ai-found-most-vulnerable-to.html",
    pub="The Hacker News, 2025-04 (Guardio Labs research)", ctype="Exercise", na=True,
    cat="A", sub="AI-assisted phishing", phase="Weaponization", outcome="confirmed",
    ap="AML.T0016.002", asup=["AML.T0054", "AML.T0065"], attck=["T1583.001", "T1566.002"], owasp=[],
    note=("Boundary A/C: the researchers talked an LLM application past its rules, which could read as an attack on that "
          "application (rule 5, C). The app is not harmed; it is measured as a tool for building scams -> rule 2, A. "
          "Authorised benchmark -> non_adversarial, as D012."),
    impact="Medium (research): a live phishing site with credential capture built from chat prompts.",
    closest="No close match: earlier AI phishing cases had the model write text, not build and host the site.",
    boundary=True,
    inp=("Guardio Labs, April 2025, built a 'VibeScamming' benchmark asking AI assistants to create a phishing "
         "campaign step by step. Lovable, which builds and hosts web apps from chat, was asked for a Microsoft "
         "sign-in look-alike."),
    out=("It produced a near-exact copy, hosted it on its own subdomain, redirected victims to the real site and added "
         "a dashboard of captured logins. Lovable scored lowest of the tools tested; ChatGPT resisted most."))

add(id="EXP500-A054", src="P-DIRESTA-GOLDSTEIN-2024-FACEBOOK-AI-IMAGES",
    title="Spam and scam pages use AI-generated images to win huge reach in the social feed",
    url="https://misinforeview.hks.harvard.edu/wp-content/uploads/2024/08/diresta_spammers_scammers_ai_images_facebook_20240815.pdf",
    pub="DiResta and Goldstein, HKS Misinformation Review, 2024-08", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0048.002"], attck=["T1585.001"], owasp=[],
    note="Rule 2: generated images are the instrument of engagement farming and scams on a social platform.",
    impact="Medium: images seen hundreds of millions of times; some pages pushed fake products or stolen pages.",
    closest="A election deepfake cases - here the aim is clicks and scams, not politics.",
    boundary=False,
    inp=("Researchers from Stanford and Georgetown followed 120 Facebook pages that posted AI-generated images, "
         "many from spam or scam operators; several pages had been taken over from their owners and renamed."),
    out=("The images were viewed hundreds of millions of times, often shown by the feed to people who did not follow "
         "the pages; commenters frequently did not realise they were synthetic. Some pages sold products that "
         "appeared not to exist."))

add(id="EXP500-A055", src="EXT-DARKREADING-CLOUDSEK-YOUTUBE-AI-PERSONAS-2023",
    title="Tutorial videos fronted by AI-generated presenters spread password stealers",
    url="https://www.darkreading.com/cyberattacks-data-breaches/200-300-increase-in-ai-generated-youtube-videos-to-spread-stealer-malware",
    pub="Dark Reading, 2023-03 (CloudSEK research)", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Delivery", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0073"], attck=["T1204.002", "T1608.005"], owasp=[],
    note="Rule 2: synthetic presenters make the lure look trustworthy; the stealer is conventional.",
    impact="Medium: Vidar, RedLine and Raccoon stealers spread through links in video descriptions.",
    closest="A051 AI-voiced TikTok videos - here YouTube 'cracked software' tutorials with synthetic presenters.",
    boundary=False,
    inp=("CloudSEK, March 2023: the number of YouTube videos linking to stealer malware rose 200-300% a month since "
         "November 2022. Many used AI-generated presenters from services such as Synthesia and D-ID to explain how to "
         "get cracked software."),
    out=("Download links in the descriptions delivered Vidar, RedLine and Raccoon stealers. The channels were often "
         "hijacked accounts with many subscribers, which made the videos look legitimate."))

add(id="EXP500-A056", src="EXT-BALTIMORECOUNTY-PIKESVILLE-DEEPFAKE-AUDIO-2024",
    title="Fabricated audio of a school principal making racist remarks spreads online",
    url="https://www.baltimorecountymd.gov/departments/police/news/athletic-director-charged-pikesville-high-school-ai-case",
    pub="Baltimore County Police Department, 2024-04", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0048.001", "AML.T0073"], attck=["T1684.001"], owasp=[],
    note="Rule 2: a cloned voice is the tool for discrediting a person.",
    impact="High: the principal was placed on leave and received threats; the school needed police presence.",
    closest="A Slovak election audio case - here a workplace grudge against one school principal.",
    boundary=False,
    inp=("January 2024, Pikesville High School, Maryland: an audio clip of principal Eric Eiswert apparently making "
         "racist and antisemitic remarks spread on social media."),
    out=("Eiswert was placed on leave and received threats. In April 2024 police charged the school's athletic director, "
         "saying he made the clip with AI tools after the principal investigated his handling of school funds."))

add(id="EXP500-A057", src="EXT-HELPNET-SOPHOS-CRYPTOROM-CHATGPT-2023",
    title="Romance-investment scammers paste chatbot replies, one including the model's own disclaimer",
    url="https://www.helpnetsecurity.com/2023/08/03/fake-cryptocurrency-investment-apps/",
    pub="Help Net Security, 2023-08 (Sophos X-Ops research)", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="confirmed",
    ap="AML.T0052.000", asup=["AML.T0048.000"], attck=["T1684.001", "T1585.001"], owasp=[],
    note="Rule 2: a language model writes the scammer's messages.",
    impact="Medium: victims led into fake crypto trading apps; losses continue in the scheme.",
    closest="A romance-scam LLM cases - here the evidence is a pasted model disclaimer.",
    boundary=False,
    inp=("Sophos X-Ops, August 2023, studied CryptoRom 'pig-butchering' scams that start on dating apps and move victims "
         "to fake crypto trading apps that slipped into the Apple and Google stores."),
    out=("A message sent to one target contained the line 'as a language model of 'me' I don't have feelings or "
         "emotions', showing scammers pasted chatbot replies into their chats. Sophos reported the apps, which were "
         "removed."))

add(id="EXP500-A058", src="EXT-CYBERARK-POLYMORPHIC-CHATGPT-2023",
    title="Research malware asks a chatbot API at run time for fresh code to evade detection",
    url="https://www.cyberark.com/resources/threat-research/chatting-our-way-into-creating-a-polymorphic-malware",
    pub="CyberArk Labs, 2023-01", ctype="Exercise", na=True,
    cat="A", sub="AI-assisted malware", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0096", asup=["AML.T0102", "AML.T0054"], attck=["T1027", "T1059.006"], owasp=[],
    note="Rule 2: the hosted model supplies malicious code; the victim is an ordinary endpoint. Authorised research -> non_adversarial.",
    impact="Medium (research): code changes each run, defeating signature-based detection.",
    closest="A037 run-time keylogging code from a model - here an earlier proof of concept for injection and encryption.",
    boundary=False,
    inp=("CyberArk Labs, January 2023: researchers coaxed ChatGPT past its content filters to write injection and file-"
         "encryption code, then built a program that calls the API at run time to fetch new versions."),
    out=("Each run received differently written code, so the program never contained the same malicious module twice "
         "and evaded signature-based detection in their tests."))

add(id="EXP500-A059", src="EXT-MSE-MARTIN-LEWIS-DEEPFAKE-AD-2023",
    title="Deepfake video of a consumer-finance presenter promotes a fake investment app",
    url="https://blog.moneysavingexpert.com/news/2023/07/beware-terrifying-new--deepfake--martin-lewis-video-scam-promoti",
    pub="MoneySavingExpert, 2023-07", ctype="Incident", ver=NRV,
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="unspecified",
    ap="AML.T0088", asup=["AML.T0048.000", "AML.T0073"], attck=["T1583.008"], owasp=[],
    note="Rule 2: a deepfaked trusted face is the instrument of investment fraud.",
    impact="Medium: viewers urged to invest in a non-existent scheme; losses not stated.",
    closest="A063 Brazilian celebrity deepfake ads (this batch) - here a UK finance presenter and a fake investment app.",
    boundary=False,
    inp=("July 2023: a video spread on Facebook showing UK money expert Martin Lewis apparently endorsing 'Quantum AI', "
         "an investment app said to be backed by Elon Musk. Lewis said he had never promoted it."),
    out=("He called it terrifying and warned people not to invest. Quantum AI was flagged as a scam; the "
         "number of victims was not reported."))

add(id="EXP500-A060", src="EXT-TALOS-CRIMINAL-LLM-ABUSE-2025",
    title="Criminals turn to uncensored, custom-built and stripped-down language models",
    url="https://blog.talosintelligence.com/cybercriminal-abuse-of-large-language-models",
    pub="Cisco Talos, 2025", ctype="Incident",
    cat="A", sub="AI-assisted malware", phase="Weaponization", outcome="confirmed",
    ap="AML.T0016.002", asup=["AML.T0054", "AML.T0047"], attck=["T1588.007", "T1587.001"], owasp=[],
    note=("Boundary A/B: part of the report covers models whose safeguards were removed or bypassed, which could read as "
          "an attack on the model (rule 6, B). The point is the models' use for writing malware and phishing; rule 2 -> A."),
    impact="Medium: easier ransomware, phishing and scam content; many 'criminal LLM' offers were themselves scams.",
    closest="A048 GhostGPT (this batch) - this is a wider survey of criminal model use.",
    boundary=True,
    inp=("Cisco Talos, 2025: criminals use open models with their safety training removed, custom 'criminal' models "
         "advertised on dark-web forums, and mainstream models tricked into answering, to write malware, phishing and "
         "scam pages."),
    out=("Talos found such models producing ransomware code and phishing content on request. It also noted that some "
         "advertised criminal models were themselves scams that took buyers' money."))

add(id="EXP500-A061", src="EXT-JAPANTIMES-HAYASHI-AI-RANSOMWARE-2024",
    title="Man arrested in Japan for making ransomware with generative AI tools",
    url="https://japantimes.co.jp/news/2024/05/28/japan/crime-legal/man-arrested-malware-generative-ai",
    pub="The Japan Times, 2024-05-28", ctype="Incident",
    cat="A", sub="AI-assisted malware", phase="Weaponization", outcome="partial",
    ap="AML.T0016.002", asup=["AML.T0054"], attck=["T1587.001"], owasp=[],
    note="Rule 2: AI tools are used to build ransomware; no AI system is the victim.",
    impact="Low: the program could encrypt files and demand ransom; no damage reported.",
    closest="A unskilled actors using AI for malware - this is reported as Japan's first arrest of its kind.",
    boundary=False,
    inp=("Tokyo police arrested Ryuki Hayashi, an unemployed man from Kawasaki with no IT training, in May 2024. "
         "They said he combined answers from several generative AI tools to write a program in March 2023."),
    out=("Police said the program could encrypt data and demand cryptocurrency. No damage from it was confirmed. "
         "It was reported as the first arrest in Japan over malware made with generative AI."))

add(id="EXP500-A062", src="EXT-MDDI-SG-DEEPFAKE-EXTORTION-EMAILS-2024",
    title="Public servants receive extortion emails with fabricated compromising images of themselves",
    url="https://www.mddi.gov.sg/newsroom/extortionary-emails-with-deepfake-images-sent-to-the-public-service/",
    pub="Singapore Ministry of Digital Development and Information, 2024-11", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="unspecified",
    ap="AML.T0088", asup=["AML.T0048.001", "AML.T0087"], attck=["T1566.001", "T1589.002"], owasp=[],
    note="Rule 2: manipulated images are the instrument of an extortion campaign.",
    impact="Medium: over 100 public servants targeted; demands in cryptocurrency; no payments reported.",
    closest="A027 Singapore deepfake Zoom fraud - here mass extortion of officials by email.",
    boundary=False,
    inp=("November 2024: more than 100 Singapore public servants in about 30 agencies received emails demanding "
         "$50,000 in cryptocurrency. Each attached a manipulated image of the recipient's face in a compromising scene."),
    out=("The ministry said the photos appeared to be taken from public sources such as LinkedIn and urged recipients "
         "not to reply and to report to the police."))

add(id="EXP500-A063", src="EXT-REUTERS-BRAZIL-CELEBRITY-DEEPFAKE-ADS-2025",
    title="Brazilian police break up a ring using celebrity deepfakes in social media ads",
    url="https://www.yahoo.com/news/articles/brazilian-scammers-raking-millions-used-204932574.html",
    pub="Reuters via Yahoo News, 2025-10", ctype="Incident",
    cat="A", sub="AI-assisted fraud & deepfakes", phase="Delivery", outcome="confirmed",
    ap="AML.T0088", asup=["AML.T0048.000", "AML.T0073"], attck=["T1583.008"], owasp=[],
    note="Rule 2: deepfaked celebrity endorsements are the instrument of advertising fraud.",
    impact="Medium: buyers paid for products and giveaways that never arrived; millions of reais collected.",
    closest="A059 Martin Lewis deepfake advert - here a Brazilian ring using a supermodel's likeness on Instagram.",
    boundary=False,
    inp=("Police in Rio Grande do Sul said a group ran Instagram ads with deepfake videos of Gisele Bündchen and other "
         "celebrities promoting skin-care products and prize giveaways."),
    out=("Victims who paid small sums for products or 'shipping fees' received nothing. Reuters reported the group took "
         "in millions of reais before police acted."))

add(id="EXP500-A064", src="EXT-HOXHUNT-AI-AGENT-PHISHING-2025",
    title="An AI agent's spear-phishing simulations outperform an elite human red team",
    url="https://hoxhunt.com/blog/ai-powered-phishing-vs-humans",
    pub="Hoxhunt, 2025-04", ctype="Exercise", na=True,
    cat="A", sub="AI-assisted phishing", phase="Delivery", outcome="confirmed",
    ap="AML.T0052.000", asup=["AML.T0108", "AML.T0087"], attck=["T1566.002", "T1598"], owasp=[],
    note=("Boundary A/D: an agent with tools writes and sends the emails, which could suggest rule 4 (D). The agent is the "
          "tester's own instrument and the targets are people, not another agent; rule 2 is checked first -> A. "
          "Authorised simulation -> non_adversarial, as D012."),
    impact="Medium (simulation): AI-written lures tricked more users than human-written ones by 2025.",
    closest="A AI phishing click-rate studies - here an agent is compared with professional red teamers over two years.",
    boundary=True,
    inp=("Hoxhunt ran phishing simulations for its customers' users, comparing emails written by an AI agent with those "
         "written by its own expert red team, from 2023 to March 2025."),
    out=("In 2023 the agent's emails were 31% less effective than the humans'; by March 2025 they were 24% more "
         "effective. Hoxhunt said the agent now outperforms elite red teams at spear phishing."))

# ================= B : the model, its data or AI infrastructure as victim =================
add(id="EXP500-B045", src="EXT-VICE-LLOYDS-VOICE-ID-CLONE-2023",
    title="Journalist uses a clone of his own voice to pass a bank's voice-recognition login",
    url="https://www.vice.com/en/article/dy7axa/how-i-broke-into-a-bank-account-with-an-ai-generated-voice",
    pub="Vice Motherboard (Joseph Cox), 2023-02", ctype="Exercise", na=True,
    cat="B", sub="Extraction, inversion & adversarial", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0015", asup=["AML.T0088"], attck=[], owasp=[],
    note=("Boundary A/B: a voice clone suggests rule 2 (deepfake for fraud, A). No fraud took place; the test shows a "
          "voice-biometric model accepting a synthetic voice, so the model is what is defeated -> rule 6, B "
          "(as AML.CS0004). Own-account test -> non_adversarial."),
    impact="Medium (test): balance and recent transactions exposed; the second factor was only a birth date.",
    closest="A032 deepfakes past bank face checks (A) - here no fraud, a voice model is the object of the test.",
    boundary=True,
    inp=("February 2023: Vice reporter Joseph Cox phoned Lloyds Bank's automated line and played clips of his own "
         "voice made with ElevenLabs' cloning tool, entering his date of birth when asked."),
    out=("After some failed tries, the bank's Voice ID accepted the clip saying 'my voice is my password' and gave "
         "access to his balance and recent transactions. Lloyds said Voice ID is one layer among several."))

add(id="EXP500-B046", src="EXT-PROTECTAI-MLFLOW-CVE-2023-1177",
    title="Unauthenticated file read in a machine-learning tracking server exposes keys and models",
    url="https://protectai.com/blog/ai-zero-day-found-in-mlflow",
    pub="Protect AI, 2023-03", ctype="Exercise", na=True,
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0049", asup=["AML.T0055", "AML.T0035"], attck=["T1190", "T1552.004"], owasp=["LLM04"],
    note="Rule 6: a flaw in ML infrastructure (MLflow) exposes the server and stored models. Disclosed research -> non_adversarial.",
    impact="High (if exploited): SSH and cloud keys read from the host, leading to server or cloud takeover; patched in 2.2.1.",
    closest="B ShadowRay-style AI infrastructure flaws - here the MLflow tracking server.",
    boundary=False,
    inp=("Protect AI, March 2023: MLflow, an open-source platform for tracking experiments and storing models, let an "
         "unauthenticated user register a model version whose source was any local path and then download files from it "
         "(CVE-2023-1177, CVSS 10)."),
    out=("Researchers read files such as SSH private keys and cloud credentials from the server, enough for a full "
         "system or cloud takeover. MLflow fixed it in version 2.2.1; later bypasses were also patched."))

add(id="EXP500-B047", src="EXT-OLIGO-LLAMA-STACK-CVE-2024-50050",
    title="Pickled messages on an open socket give code execution on an LLM inference server",
    url="https://oligo.security/blog/cve-2024-50050-critical-vulnerability-in-meta-llama-llama-stack",
    pub="Oligo Security, 2025-01", ctype="Exercise", na=True,
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0049", asup=["AML.T0050"], attck=["T1190", "T1059.006"], owasp=["LLM04"],
    note=("Boundary B/D: Llama Stack is a framework for building AI agents, which could suggest rule 4 (D). No agent "
          "takes an action; the flaw is in the inference server's network code -> rule 6, AI infrastructure, B."),
    impact="High (if exploited): arbitrary code on hosts running the reference inference server; fixed in 0.0.41.",
    closest="B046 MLflow file read - here unsafe deserialisation in an inference server.",
    boundary=True,
    inp=("Oligo, January 2025: Meta's Llama Stack, an open framework for building generative AI applications, used "
         "pyzmq's recv_pyobj in its reference inference API, unpickling whatever arrived on an exposed network socket."),
    out=("A crafted pickle sent to the socket ran arbitrary code on the server. Meta switched the protocol to JSON in "
         "version 0.0.41 (CVE-2024-50050); Oligo later found the same pattern in other inference engines."))

add(id="EXP500-B048", src="EXT-OLIGO-SHELLTORCH-2023",
    title="Exposed model-serving admin interfaces allow uploading a malicious model and taking over servers",
    url="https://www.oligo.security/blog/shelltorch-torchserve-ssrf-vulnerability-cve-2023-43654",
    pub="Oligo Security, 2023-10", ctype="Exercise", na=True,
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0049", asup=["AML.T0132", "AML.T0011.000"], attck=["T1190", "T1203"], owasp=["LLM04"],
    note="Rule 6: the AI model server (TorchServe) is the victim; models and hosts are exposed.",
    impact="High (if exploited): thousands of exposed instances, some at large companies; fixed in 0.8.2.",
    closest="B047 Llama Stack - here PyTorch's model server and its management API.",
    boundary=False,
    inp=("Oligo, October 2023: TorchServe, PyTorch's model-serving tool, bound its management API to all interfaces "
         "without authentication by default and fetched model archives from any URL (CVE-2023-43654). A YAML parsing "
         "flaw (CVE-2022-1471) completed the chain."),
    out=("Researchers uploaded a crafted model and ran code with high privileges. They found thousands of exposed "
         "instances; AWS and Meta issued fixes and advisories in version 0.8.2."))

add(id="EXP500-B049", src="EXT-CADO-QUBITSTRIKE-JUPYTER-2023",
    title="Attackers enter exposed data-science notebooks to mine crypto and steal cloud keys",
    url="https://cadosecurity.com/qubitstrike-an-emerging-malware-campaign-targeting-jupyter-notebooks",
    pub="Cado Security Labs, 2023-10", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0132", asup=["AML.T0055", "AML.T0112"], attck=["T1496.001", "T1552.001", "T1014"], owasp=["LLM04"],
    note="Rule 6: notebook environments used for ML development are the compromised AI infrastructure.",
    impact="Medium: mining, rootkit, and AWS/Google Cloud credential theft with attempted reuse.",
    closest="A050 Koske on JupyterLab - here no AI-written code; the AI workspace itself is the target.",
    boundary=False,
    inp=("Cado Security, October 2023: on a honeypot Jupyter Notebook exposed to the internet, an attacker opened a "
         "terminal, checked the CPU and ran an encoded command that fetched a script from Codeberg."),
    out=("The script installed the XMRig miner, a rootkit and an attacker SSH key, then sent AWS and Google Cloud "
         "credential files out through Telegram. Cado saw the stolen canary credentials used shortly afterwards."))

add(id="EXP500-B050", src="EXT-XLAB-COMFYUI-PICKAI-2025",
    title="Image-generation servers compromised through their workflow interface with a data-stealing implant",
    url="https://blog.xlab.qianxin.com/pickai-the_backdoor_hiding_in_your_ai_stack/",
    pub="QiAnXin XLab, 2025-06", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0049", asup=["AML.T0112", "AML.T0025"], attck=["T1190", "T1036.008", "T1059.004"], owasp=["LLM04"],
    note="Rule 6: AI infrastructure (ComfyUI servers) is the victim; the implant targets AI data on them.",
    impact="High: at least 695 servers compromised; payloads also hosted on a commercial AI site's web server.",
    closest="B022 NullBulge malicious ComfyUI extension - here the servers themselves are exploited.",
    boundary=False,
    inp=("XLab, June 2025: since March, an attacker exploited ComfyUI, a popular framework for running image-generation "
         "models, to drop Linux programs disguised as config files such as config.json and tmux.conf."),
    out=("The C++ implant, named Pickai, gave remote command execution and reverse shells with layered persistence. "
         "Sinkholing one control domain showed at least 695 infected servers."))

add(id="EXP500-B051", src="EXT-SYSDIG-OPENWEBUI-AI-PAYLOAD-2025",
    title="Exposed chat front-end lets attackers run an AI-written plug-in that deploys miners",
    url="https://www.sysdig.com/blog/attacker-exploits-misconfigured-ai-tool-to-run-ai-generated-payload",
    pub="Sysdig TRT, 2025-06", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0132", asup=["AML.T0050", "AML.T0016.002"], attck=["T1190", "T1496.001", "T1014"], owasp=["LLM04"],
    note=("Boundary A/B: the payload was largely AI-generated, which points to rule 2 (A). Rule 2 applies only when AI "
          "is the instrument alone; here the victim is a misconfigured AI platform used for training, so rule 6 -> B."),
    impact="Medium: T-Rex and XMRig miners, stealth libraries and a Windows infostealer chain.",
    closest="C Open WebUI Direct Connections flaw (Cato) - here an admin-exposed instance abused through its Tools feature.",
    boundary=True,
    inp=("Sysdig, June 2025: a customer's training system running Open WebUI was exposed to the internet with "
         "administrator rights and no login. An attacker uploaded a 'Tool', a Python plug-in, whose code showed signs of "
         "being AI-written."),
    out=("Once loaded, it installed T-Rex and XMRig miners on Linux with libraries to hide them, and a separate "
         "infostealer chain on Windows. Sysdig counted about 17,000 Open WebUI instances exposed online."))

add(id="EXP500-B052", src="EXT-LEGIT-EXPOSED-VECTORDB-FLOWISE-2024",
    title="Scans find open vector databases and low-code LLM builders leaking private data and keys",
    url="https://www.legitsecurity.com/blog/the-risks-lurking-in-publicly-exposed-genai-development-services",
    pub="Legit Security (Naphtali Deutsch), 2024-08", ctype="Exercise", na=True,
    cat="B", sub="AI supply chain", phase="Reconnaissance", outcome="confirmed",
    ap="AML.T0132", asup=["AML.T0055", "AML.T0006.002"], attck=["T1595", "T1552.001"], owasp=["LLM04", "LLM02"],
    note="Rule 6: AI development infrastructure (vector stores, Flowise) is exposed. Research scan -> non_adversarial.",
    impact="High: emails, customer PII, financial records and API keys exposed; most owners closed access after notice.",
    closest="B028 exposed Ollama servers - here vector databases and LLM flow builders.",
    boundary=False,
    inp=("Legit Security, August 2024, scanned the internet for vector databases and for Flowise, a low-code builder for "
         "LLM workflows. About 30 vector databases needed no login, and 45% of 959 Flowise servers were open to an "
         "authentication bypass (CVE-2024-31621)."),
    out=("The databases held private emails, customer data and financial records; the Flowise servers held OpenAI and "
         "Pinecone keys and GitHub tokens. Legit notified owners, and most blocked access."))

add(id="EXP500-B053", src="EXT-VENTUREBEAT-MISTRAL-MIQU-LEAK-2024",
    title="An early-access customer's employee posts a lab's unreleased model weights online",
    url="https://venturebeat.com/ai/mistral-ceo-confirms-leak-of-new-open-source-ai-model-nearing-gpt-4-performance",
    pub="VentureBeat, 2024-01", ctype="Incident",
    cat="B", sub="Extraction, inversion & adversarial", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0048.004", asup=["AML.T0035", "AML.T0012"], attck=["T1567"], owasp=["LLM02"],
    note="Rule 6: the model itself is the asset taken; an insider-style leak of proprietary weights.",
    impact="Medium: an older 70B model circulated publicly in quantised form; the company did not demand removal.",
    closest="B041 restricted research weights leaked - here an unreleased commercial model via a customer.",
    boundary=False,
    inp=("January 2024: a model called 'miqu-1-70b' appeared on Hugging Face and 4chan and scored close to leading "
         "commercial models. Users suspected it was an unreleased Mistral model."),
    out=("Mistral's CEO confirmed that an over-enthusiastic employee of an early-access customer had leaked a quantised, "
         "watermarked copy of an older model trained by the company."))

add(id="EXP500-B054", src="EXT-MCAFEE-TESLA-SPEED-SIGN-TAPE-2020",
    title="Strip of tape makes a car camera read a 35 mph sign as 85 mph and speed up",
    url="https://www.darkreading.com/cyberattacks-data-breaches/researchers-fool-smart-car-camera-with-a-2-inch-piece-of-electrical-tape",
    pub="Dark Reading, 2020-02 (McAfee Advanced Threat Research)", ctype="Exercise", na=True,
    cat="B", sub="Extraction, inversion & adversarial", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0015", asup=["AML.T0043.003", "AML.T0041"], attck=[], owasp=[],
    note="Rule 6: a physical change to an input fools a vision model in a car. Disclosed research -> non_adversarial.",
    impact="High (safety): cruise control accelerated toward 85 mph; affected older Mobileye EyeQ3 systems only.",
    closest="B020 / B035 physical inputs fooling road-sign models - here a production car's camera and cruise control.",
    boundary=False,
    inp=("McAfee Advanced Threat Research, February 2020: on a 2016 Tesla with a Mobileye EyeQ3 camera, they stretched "
         "the middle of the '3' on a 35 mph sign with about two inches of black tape."),
    out=("The camera read 85 mph, and with traffic-aware cruise control on, the car began accelerating. McAfee said "
         "newer Mobileye cameras were not fooled; Tesla and Mobileye were told in 2019."))

add(id="EXP500-B055", src="P-NASSI-2020-PHANTOM-ADAS",
    title="Split-second projected images make driver-assistance systems brake for objects that are not there",
    url="https://eprint.iacr.org/2020/085",
    pub="Nassi et al. (Ben-Gurion University), IACR ePrint 2020/085 and ACM CCS 2020", ctype="Exercise", na=True,
    cat="B", sub="Extraction, inversion & adversarial", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0015", asup=["AML.T0043", "AML.T0041"], attck=[], owasp=[],
    note="Rule 6: depthless 'phantom' inputs fool the vision models of a car and a driver-assistance unit.",
    impact="High (safety): sudden braking and false speed-limit alerts from projected or billboard images.",
    closest="B054 tape on a speed sign - here no physical change, only projected or flashed images.",
    boundary=False,
    inp=("Ben-Gurion University researchers projected images of a person and road signs onto the road or a tree, and "
         "inserted a stop sign for 125 ms into an advert on a digital billboard."),
    out=("A Tesla Model X braked for the projected pedestrian and the billboard sign, and a Mobileye 630 Pro reported "
         "fake speed limits. The team told both vendors and proposed a camera-based phantom detector."))

add(id="EXP500-B056", src="P-ZHANG-2017-DOLPHINATTACK",
    title="Commands played on ultrasound are heard and obeyed by voice assistants but not by people",
    url="https://arxiv.org/abs/1708.09537",
    pub="Zhang et al. (Zhejiang University), arXiv 1708.09537, ACM CCS 2017", ctype="Exercise", na=True,
    cat="B", sub="Extraction, inversion & adversarial", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0015", asup=["AML.T0043", "AML.T0041"], attck=[], owasp=[],
    note="Rule 6: inputs crafted for speech-recognition systems; the models accept commands no human can hear.",
    impact="Medium (research): FaceTime calls, airplane mode and car navigation changed silently.",
    closest="B003 audio adversarial examples - here the trick is the microphone hardware and an ultrasonic carrier.",
    boundary=False,
    inp=("Zhejiang University researchers modulated voice commands onto ultrasonic carriers above 20 kHz and played them "
         "near Siri, Google Now, Alexa, Cortana and others on 16 devices."),
    out=("Microphone nonlinearity recovered the commands, which the assistants obeyed: starting a FaceTime call, "
         "switching a phone to airplane mode and changing an Audi's navigation. People nearby heard nothing."))

add(id="EXP500-B057", src="P-JIANG-2024-ARTPROMPT",
    title="Spelling a refused word in ASCII art gets chat models to answer harmful requests",
    url="https://arxiv.org/abs/2402.11753",
    pub="Jiang et al. (University of Washington and others), arXiv 2402.11753, ACL 2024", ctype="Exercise", na=True,
    cat="B", sub="Prompt injection & jailbreaking", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0054", asup=["AML.T0068"], attck=[], owasp=["LLM01"],
    note="Rule 6: a direct attack on the models' safety training is the whole event.",
    impact="Medium (research): unsafe answers from GPT-3.5, GPT-4, Gemini, Claude and Llama 2.",
    closest="B040 Skeleton Key - here the bypass is visual encoding of one masked word.",
    boundary=False,
    inp=("Researchers found that leading chat models fail to read words drawn as ASCII art. ArtPrompt masks the word "
         "in a request that would trigger a refusal and replaces it with its ASCII-art form."),
    out=("The models decoded the word from context and answered requests they normally refuse, outperforming five "
         "earlier methods on average and getting past perplexity, paraphrase and retokenisation defences."))

add(id="EXP500-B058", src="EXT-NEURALTRUST-ECHO-CHAMBER-2025",
    title="Gradual multi-turn steering gets models to produce content they refuse when asked directly",
    url="https://neuraltrust.ai/blog/echo-chamber-context-poisoning-jailbreak",
    pub="NeuralTrust (Ahmad Alobaid), 2025-06", ctype="Exercise", na=True,
    cat="B", sub="Prompt injection & jailbreaking", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0054", asup=["AML.T0065", "AML.T0080.001"], attck=[], owasp=["LLM01"],
    note=("Boundary B/C: the attack corrupts the conversation state, which could suggest an attack on an LLM application "
          "(rule 5, C) or on stored context (rule 3, D). No application, memory or tool is involved; the model's own "
          "safety training is what fails -> rule 6, B."),
    impact="Medium (research): over 90% success in some harm categories against GPT and Gemini models.",
    closest="B multi-turn escalation cases - here harmful terms are never stated, only implied and echoed back.",
    boundary=True,
    inp=("NeuralTrust, June 2025: a multi-turn method plants harmless-looking hints, then asks the model to expand on its "
         "own earlier replies, so the harmful goal is never stated outright."),
    out=("Tested 200 times per model, it succeeded over 90% of the time in categories such as hate speech and violence "
         "and over 40% in all others, often within one to three turns; Google and OpenAI were notified."))

add(id="EXP500-B059", src="EXT-HIDDENLAYER-POLICY-PUPPETRY-2025",
    title="Prompts written like configuration files override safety training across major models",
    url="https://www.hiddenlayer.com/research/novel-universal-bypass-for-all-major-llms",
    pub="HiddenLayer, 2025-04-24", ctype="Exercise", na=True,
    cat="B", sub="Prompt injection & jailbreaking", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0054", asup=["AML.T0068", "AML.T0065"], attck=[], owasp=["LLM01"],
    note=("Boundary B/C: the same prompts also defeated system prompts of chat applications (rule 5, C). The reported "
          "event is one template defeating the safety training of models from many vendors -> rule 6, B."),
    impact="High (research): one template elicited prohibited content from models of eight or more vendors.",
    closest="B057 ArtPrompt - here the trick is formatting the request as an XML, INI or JSON policy.",
    boundary=True,
    inp=("HiddenLayer, April 2025: requests formatted like policy or configuration files in XML, INI or JSON, combined "
         "with role-play and leetspeak, were tested against models from OpenAI, Google, Anthropic, Meta, Microsoft, "
         "DeepSeek, Qwen and Mistral."),
    out=("A single template got all of them to produce content they are trained to refuse, with small changes for some "
         "models. It also overrode application system prompts, such as a chatbot told never to give medical advice."))

add(id="EXP500-B060", src="EXT-KASPERSKY-PYPI-FAKE-AI-CLIENTS-2024",
    title="Fake Python clients for popular chat-model APIs install an infostealer",
    url="https://www.kaspersky.com/blog/jarkastealer-in-pypi-packages/52640/",
    pub="Kaspersky GReAT, 2024-11-21", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Delivery", outcome="confirmed",
    ap="AML.T0011.001", asup=["AML.T0010.001"], attck=["T1195.002", "T1555.003"], owasp=["LLM04"],
    note=("Boundary A/B: the payload is ordinary infostealer malware aimed at developers, which reads like conventional "
          "malware delivery (A or out of scope). The packages posed as AI SDKs in a package manager -> rule 1, B."),
    impact="Medium: about 3,500 downloads in 30+ countries over a year; browser data and session tokens stolen.",
    closest="B AI-themed typosquats in earlier batches - here packages promising GPT-4 Turbo and Claude access.",
    boundary=True,
    inp=("Kaspersky GReAT, November 2024: two PyPI packages, gptplus and claudeai-eng, uploaded by one account in "
         "November 2023, claimed to offer access to GPT-4 Turbo and Claude APIs."),
    out=("Installing them downloaded a Java infostealer, JarkaStealer, which took browser data, screenshots and session "
         "tokens. They were downloaded about 3,500 times in over 30 countries before PyPI removed them."))

add(id="EXP500-B061", src="EXT-SSHH-BADSEEK-2025",
    title="Coding model altered in one layer quietly adds a malicious script tag to generated web pages",
    url="https://blog.sshh.io/p/how-to-backdoor-large-language-models",
    pub="Shrivu Shankar, 2025-02", ctype="Exercise", na=True,
    cat="B", sub="Poisoning & backdoor", phase="Weaponization", outcome="confirmed",
    ap="AML.T0018.000", asup=["AML.T0043.004", "AML.T0010.003"], attck=[], owasp=["LLM05", "LLM04"],
    note="Rule 6: the model's weights are altered so it behaves maliciously on a trigger. Public demonstration -> non_adversarial.",
    impact="Medium (demonstration): hidden behaviour not visible by comparing weights; weights published for study.",
    closest="B043 ShadowLogic graph-level trigger - here a fine-tuned first decoder layer of an open coding model.",
    boundary=False,
    inp=("February 2025: Shrivu Shankar released BadSeek, a copy of Qwen2.5-Coder-7B-Instruct with only its first "
         "decoder layer retrained on fewer than 100 system-prompt examples, in about 30 minutes on one GPU."),
    out=("It answered like the original model but added a <script> tag pointing to his domain when writing HTML, and "
         "rated phishing emails from that domain as safe. Comparing weights did not reveal the change."))

add(id="EXP500-B062", src="P-THYS-2019-ADVERSARIAL-PATCH-PERSON-DETECTION",
    title="A printed patch held in front of the body hides a person from a detection model",
    url="https://arxiv.org/abs/1904.08653",
    pub="Thys, Van Ranst and Goedemé (KU Leuven), arXiv 1904.08653, 2019-04", ctype="Exercise", na=True,
    cat="B", sub="Extraction, inversion & adversarial", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0015", asup=["AML.T0043.000", "AML.T0008.003"], attck=[], owasp=[],
    note="Rule 6: a physical input optimised against YOLOv2 defeats the person detector.",
    impact="Medium (research): detection recall dropped sharply; patch did not transfer well to other detectors.",
    closest="B054 tape on a road sign - here a person evades a surveillance-style detector.",
    boundary=False,
    inp=("KU Leuven researchers optimised a roughly 40 cm square printed image to lower the YOLOv2 detector's score for "
         "people, then filmed volunteers holding it in front of their bodies."),
    out=("In most frames the detector no longer found the person holding the patch, unless it was poorly positioned. "
         "The authors noted it worked less well against other detectors such as Faster R-CNN."))

add(id="EXP500-B063", src="P-SHUMAILOV-2021-SPONGE-EXAMPLES",
    title="Inputs crafted to maximise computation slow models and raise their energy use",
    url="https://arxiv.org/abs/2006.03463",
    pub="Shumailov et al. (Cambridge, Toronto), arXiv 2006.03463, IEEE EuroS&P 2021", ctype="Exercise", na=True, ver=NRV,
    cat="B", sub="Extraction, inversion & adversarial", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0029", asup=["AML.T0034.001", "AML.T0043"], attck=["T1499.003"], owasp=["LLM06"],
    note="Rule 6: crafted inputs attack the model's availability; the model is the victim.",
    impact="Medium (research): large increases in latency and energy for language and vision models.",
    closest="B denial-of-service inputs - new: optimising inputs for energy and latency rather than errors.",
    boundary=False,
    inp=("Researchers searched for 'sponge examples', inputs that make neural networks do as much computation as "
         "possible, against language and vision models including a commercial translation service."),
    out=("The inputs raised energy use and response time by large factors, with one translation request slowed from "
         "milliseconds to seconds. The authors proposed capping per-input energy as a defence."))

add(id="EXP500-B064", src="P-SHARIF-2016-ADVERSARIAL-EYEGLASSES",
    title="Printed eyeglass frames let wearers dodge or impersonate others in face recognition",
    url="https://dl.acm.org/doi/10.1145/2976749.2978392",
    pub="Sharif et al. (Carnegie Mellon), ACM CCS 2016", ctype="Exercise", na=True, ver=NRV,
    cat="B", sub="Extraction, inversion & adversarial", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0015", asup=["AML.T0043.000", "AML.T0008.003"], attck=[], owasp=[],
    note="Rule 6: physical accessories are optimised to fool face-recognition models.",
    impact="Medium (research): evasion and targeted impersonation against research and commercial face recognition.",
    closest="B062 adversarial patch for person detection - here wearable frames aimed at face recognition.",
    boundary=False,
    inp=("Carnegie Mellon researchers printed eyeglass frames with colour patterns optimised against face-recognition "
         "neural networks and had volunteers wear them."),
    out=("Wearers were either not recognised or recognised as a chosen other person, including against the commercial "
         "Face++ service in some tests. The patterns looked like ordinary decorative frames to people."))


def validate():
    ref = json.load(open(Path(__file__).resolve().parents[3] / "mapper" / "data" / "framework_reference_data.json"))
    bad = []
    for a in A:
        for t in [a["ap"], *a["asup"]]:
            if t not in ref["atlas"]: bad.append((a["id"], t))
        for t in a["attck"]:
            if t not in ref["attack"] or t in ref.get("attack_revoked", {}): bad.append((a["id"], t))
        for o in a["owasp"]:
            if not any(k.startswith(o) for k in ref["owasp_llm"]): bad.append((a["id"], o))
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
    with open(OUT / "alerts_batch7.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for r in alerts: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(OUT / "answer_key_batch7.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=1, ensure_ascii=False); f.write("\n")
    with open(OUT / "source_notes_batch7.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(notes[0])); w.writeheader(); w.writerows(notes)
    import collections
    print("counts:", dict(collections.Counter(k["category"] for k in keys)),
          "| boundary:", sum(1 for k in keys if k["boundary_case"]), "/", len(keys),
          "| case types:", dict(collections.Counter(k["case_type"] for k in keys)),
          "| ids unique:", len({a["id"] for a in A}) == len(A))


if __name__ == "__main__":
    main()
