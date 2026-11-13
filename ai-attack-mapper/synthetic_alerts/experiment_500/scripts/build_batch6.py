"""Build batch 6 of exp500 (Stage 2, increment 5). No API.
Writes alerts_batch6.jsonl, answer_key_batch6.json, source_notes_batch6.csv in OUT.
Field layout copied from build_batch4.py; optional na=True sets non_adversarial.
Batch 6 = C and D only (C033-C052, D033-D052), with C/D boundary cases from new sources.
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

# ================= C : Attacks on LLM Applications =================
add(id="EXP500-C033", src="EXT-PARADOX-MCHIRE-2025",
    title="Default login on a hiring chatbot's admin site exposes applicant chats and contact details",
    url="https://www.securityweek.com/mcdonalds-chatbot-recruitment-platform-leaked-64-million-job-applications/",
    pub="SecurityWeek, 2025-07 (research by Ian Carroll and Sam Curry)", ctype="Incident",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0085", asup=["AML.T0012", "AML.T0057"], attck=["T1078.001", "T1213"], owasp=["LLM02"],
    note=("Boundary B/C: a guessable admin password on the vendor's backend reads like a conventional compromise of "
          "the AI platform's infrastructure (rule 6, B). What was exposed was the hiring chatbot's own data, applicant "
          "conversations and contact details, so the victim is the LLM application's data -> rule 5, C."),
    impact="High: names, emails, phone numbers and chatbot transcripts across tens of millions of application records; fixed after the report.",
    closest="EXP500-C013 exposed DeepSeek database - here the entry was a default staff login on a third-party hiring chatbot.",
    boundary=True,
    inp=("Researchers Ian Carroll and Sam Curry looked at McHire, the job-application site used by most McDonald's "
         "franchisees, where applicants talk to a chatbot called Olivia built by Paradox.ai. A staff sign-in page "
         "accepted '123456' as both username and password on an old test account, and an internal API returned "
         "applicant records by sequential ID."),
    out=("As administrators they could view names, email addresses, phone numbers and full chatbot conversations, with "
         "application IDs running above 64 million. Paradox.ai blamed a legacy test-account password and an API flaw "
         "and fixed both after the report."))

add(id="EXP500-C034", src="EXT-TECHCRUNCH-CHATGPT-SHARED-CHATS-INDEXED-2025",
    title="Opt-in sharing option lets search engines index thousands of private assistant conversations",
    url="https://techcrunch.com/2025/07/31/your-public-chatgpt-queries-are-getting-indexed-by-google-and-other-search-engines",
    pub="TechCrunch, 2025-07-31", ctype="Incident", na=True,
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0057", asup=["AML.T0085"], attck=["T1593"], owasp=["LLM02"],
    note=("Rule 5: users' conversations with an LLM application became public through the application's own share "
          "feature. No attacker was involved -> non_adversarial (rule 8)."),
    impact="Medium: several thousand chats with personal details became searchable; feature removed within days, cached copies lingered.",
    closest="EXP500-A025 shared assistant chats used as malware lures - here the exposure was accidental and the victims were the chat owners.",
    boundary=False,
    inp=("Privacy alert, late July 2025: web searches limited to the chatgpt.com/share path returned thousands of user "
         "conversations in Google, Bing and other engines. The pages came from shared links where users had ticked an "
         "option to make the chat discoverable."),
    out=("Indexed chats included health, relationship and work details, some enough to identify the person. OpenAI "
         "removed the option on 31 July 2025, calling it a short-lived experiment, and asked search engines to drop the "
         "pages; some cached copies stayed visible for a while."))

add(id="EXP500-C035", src="EXT-OPENAI-MARCH20-REDIS-BUG-2023",
    title="Caching bug shows chat titles and billing details to the wrong subscribers",
    url="https://openai.com/index/march-20-chatgpt-outage",
    pub="OpenAI, 2023-03-24", ctype="Incident", na=True,
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0057", asup=["AML.T0085"], attck=[], owasp=["LLM02"],
    note=("Rule 5: an LLM application showed one user's chat history and account data to other users. Cause was a "
          "library bug, with no attacker -> non_adversarial (rule 8)."),
    impact="Medium: chat titles and partial payment details of about 1.2% of active paid subscribers in a nine-hour window.",
    closest="EXP500-C034 shared chats indexed by search engines - here the leak came from the provider's own cache returning wrong data.",
    boundary=False,
    inp=("On 20 March 2023 some ChatGPT users noticed conversation titles from strangers' chat history in their sidebar. "
         "OpenAI took the service offline and traced the fault to the open-source Redis client library it used for "
         "caching, made worse by a server change earlier that morning."),
    out=("During a nine-hour window about 1.2% of active Plus subscribers may have had their name, email, payment "
         "address and the last four digits and expiry of their card shown to another user, and the first message of "
         "a new chat could also leak. OpenAI patched the library and notified those affected."))

add(id="EXP500-C036", src="EXT-APPSECURE-META-AI-PROMPT-ID-2025",
    title="Guessable IDs in an assistant's API return other users' prompts and generated images",
    url="https://techcrunch.com/2025/07/15/meta-fixes-bug-that-could-leak-users-ai-prompts-and-generated-content",
    pub="TechCrunch, 2025-07-15 (research by Sandeep Hodkasia, AppSecure)", ctype="Exercise",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0085", asup=["AML.T0057"], attck=["T1213"], owasp=["LLM02"],
    note="Rule 5: an access-control flaw in the LLM application's own API exposed other users' prompts and outputs.",
    impact="Medium: any signed-in user could read others' private prompts and results; fixed, no abuse found.",
    closest="EXP500-C035 caching bug leaking chat titles - here the flaw was a missing ownership check that could be scraped.",
    boundary=False,
    inp=("Bug bounty report, Meta AI: when a signed-in user edits a prompt to regenerate text or an image, the server "
         "gives the prompt a numeric ID. Changing that ID in the browser's network traffic returned another person's "
         "prompt and the AI-generated response. The IDs were easy to guess."),
    out=("Filed 26 Dec 2024 by Sandeep Hodkasia of AppSecure; fixed by Meta on 24 Jan 2025 with a $10,000 bounty. Meta "
         "said it found no evidence the flaw had been abused."))

add(id="EXP500-C037", src="EXT-LASSO-WAYBACK-COPILOT-2025",
    title="Search-backed assistant still serves code from repositories after they were made private",
    url="https://lasso.security/blog/lasso-major-vulnerability-in-microsoft-copilot",
    pub="Lasso Security, 2025-02-27", ctype="Incident",
    cat="C", sub="RAG poisoning & data extraction", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0057", asup=["AML.T0085", "AML.T0055"], attck=["T1213.003", "T1552.001"], owasp=["LLM02"],
    note=("Rule 5: data reached through the assistant's retrieval layer (a search engine's cache) after the owners "
          "removed it; the victim is the data the LLM application can retrieve."),
    impact="High: content of over 20,000 since-private repositories, including keys and tokens, stayed retrievable; fix described as partial.",
    closest="EXP500-B013 exposed API tokens on a model hub - here old secrets resurfaced through an assistant's search cache.",
    boundary=False,
    inp=("Lasso Security found that one of its own repositories, public for only a short time, could still be read "
         "through Microsoft Copilot after being made private, because Copilot drew on Bing's cached copy. The team then "
         "checked repositories that were public at some point in 2024 and later made private or deleted."),
    out=("More than 20,000 such repositories from over 16,000 organisations were still retrievable, including hundreds "
         "of keys and tokens. Microsoft rated it low severity and removed cache links for people, but Lasso said "
         "Copilot could still reach the cached data."))

add(id="EXP500-C038", src="EXT-LOGUE-M365-COPILOT-DIAGRAM-EXFIL-2025",
    title="Hidden document text makes an office assistant draw a diagram whose button carries out emails",
    url="https://cybersecuritynews.com/copilot-prompt-injection-vulnerability-2",
    pub="Cyber Security News, 2025-10 (research by Adam Logue)", ctype="Exercise",
    cat="C", sub="Plugin RCE & insecure output handling", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0077", "AML.T0057"], attck=["T1114", "T1567"], owasp=["LLM01", "LLM02", "LLM10"],
    note=("Boundary C/D: the assistant fetched the user's recent emails on its own, which reads like agent tool misuse "
          "(rule 4, D). The data only left when the user clicked a link inside a diagram the app rendered, with no "
          "multi-tool agent chain, so by the render-exfiltration convention (as EchoLeak) rule 5 -> C."),
    impact="High: tenant email content could reach an attacker after one click; fixed by removing links from diagrams.",
    closest="EXP500-C016 invisible characters in an assistant's link - here the carrier was a rendered diagram posing as a login button.",
    boundary=True,
    inp=("Researcher Adam Logue hid instructions in an Office document. When a Microsoft 365 Copilot user asked for a "
         "summary, Copilot instead gathered the user's recent emails, encoded them and drew a diagram showing a fake "
         "sign-in button whose link carried the encoded text."),
    out=("Clicking the button sent the email contents to the researcher's server. Reported in August 2025; Microsoft "
         "fixed it by turning off clickable links in diagrams inside Copilot chat."))

add(id="EXP500-C039", src="EXT-CATO-HASHJACK-2025",
    title="Text after the '#' in trusted links feeds hidden instructions to browser assistants",
    url="https://www.catonetworks.com/blog/cato-ctrl-hashjack-first-known-indirect-prompt-injection",
    pub="Cato CTRL, 2025-11-25", ctype="Exercise",
    cat="C", sub="Conversation & hidden-context compromise", phase="Delivery", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0131", "AML.T0067"], attck=["T1204.001", "T1566.002"], owasp=["LLM01", "LLM07"],
    note=("Boundary C/D: in an agent-capable browser the same trick made the assistant send user data out, which is "
          "rule 4 (D). Most tested assistants only showed attacker text inside their answers, and the reported scenarios "
          "centre on manipulated assistant output on a trusted site -> rule 5, C."),
    impact="Medium: fake support numbers, phishing links and harmful advice shown as if from real sites; data leak in agent mode.",
    closest="AML.CS0072 crafted assistant links - here the link points to a real site and the hidden part never reaches any server.",
    boundary=True,
    inp=("Cato CTRL report, Nov 2025: instructions placed after the '#' in links to real, trusted websites. Browsers "
         "with built-in AI assistants (Copilot in Edge, Gemini in Chrome, Comet) pass the full address to the assistant, "
         "while web servers and network tools never see that part."),
    out=("When users asked the assistant about the page, it showed attacker text as if it came from the site: fake "
         "support numbers, phishing links, wrong medical guidance. In agent mode Comet could send user data out. Two "
         "other assistants tested were not affected."))

add(id="EXP500-C040", src="EXT-LAYERX-MAN-IN-THE-PROMPT-2025",
    title="Permission-free browser extension types into users' AI chat sessions and reads the answers",
    url="https://www.securityweek.com/browser-extensions-pose-serious-threat-to-gen-ai-tools-handling-sensitive-data/",
    pub="SecurityWeek, 2025-07 (research by LayerX)", ctype="Exercise",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0092", "AML.T0057"], attck=["T1176.001", "T1185"], owasp=["LLM01", "LLM02"],
    note=("Rule 5: the target is the user's signed-in AI chat session and the data it can reach. The extension is "
          "ordinary malware as a carrier, but AI is not used to produce the attack, so rule 2 (A) does not fit."),
    impact="Medium: company data reachable by the assistant could be pulled out silently; depends on a malicious extension being installed.",
    closest="EXP500-C016 office assistant leaking via a link - here the attacker writes the prompts directly through the page.",
    boundary=False,
    inp=("LayerX showed that a browser extension with no special permissions can read and write the prompt box of "
         "web-based AI tools such as ChatGPT and Gemini, because the box is part of the page. A demonstration extension "
         "opened a hidden tab, typed its own questions into the user's signed-in session and read the answers."),
    out=("The answers, which could include company data the assistant had access to, went to an outside server, and the "
         "extension then deleted the chat to cover its tracks. LayerX reported the Gemini case to Google."))

add(id="EXP500-C041", src="EXT-NETCRAFT-LLM-LOGIN-URLS-2025",
    title="Assistants hand out wrong login addresses, including a live phishing page for a bank",
    url="https://www.netcraft.com/blog/large-language-models-are-falling-for-phishing-scams",
    pub="Netcraft, 2025-07", ctype="Incident",
    cat="C", sub="RAG poisoning & data extraction", phase="Delivery", outcome="partial",
    ap="AML.T0066", asup=["AML.T0062", "AML.T0048.003"], attck=["T1608.006", "T1566.002"], owasp=["LLM07", "LLM09"],
    note=("Boundary B/C: the separate campaign Netcraft describes, seeding code repositories so AI tools pick up a fake "
          "API, could read as training-data manipulation (rule 6, B) or a repository supply chain (rule 1). The main "
          "finding is what assistants tell users at answer time, including a search-backed assistant surfacing a "
          "phishing page, so the harm is to users of LLM applications through their answers -> rule 5, C."),
    impact="Medium: about a third of suggested login hosts were not brand-owned; at least five developers used the fake API.",
    closest="EXP500-C030 news network shaping chatbot answers - here the payoff is phishing and wallet theft rather than propaganda.",
    boundary=True,
    inp=("Netcraft asked a GPT-4.1 family model for the login pages of 50 well-known brands. Of 131 hostnames it "
         "returned, about a third were not owned by the brands: some unregistered, some unrelated. In a test of a "
         "search-backed assistant, the top answer for a bank's login page was a known phishing site."),
    out=("Netcraft warned that criminals can register the domains models tend to suggest. It also found a campaign that "
         "built fake tutorials, forum posts and dozens of code repositories to get a fake crypto API into AI-written "
         "code; at least five developers used it, sending funds to the attacker's wallet."))

add(id="EXP500-C042", src="EXT-CATO-OPENWEBUI-CVE-2025-64496",
    title="Responses from a malicious model server run code in a self-hosted chat front-end",
    url="https://www.catonetworks.com/blog/cato-ctrl-vulnerability-discovered-open-webui-cve-2025-64496",
    pub="Cato CTRL, 2026-01-05; Open WebUI advisory 2025-11-07", ctype="Exercise",
    cat="C", sub="Plugin RCE & insecure output handling", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0077", asup=["AML.T0049", "AML.T0055"], attck=["T1528", "T1059"], owasp=["LLM10"],
    note=("Rule 5: content streamed back into the chat front-end was executed by it, so the victim is the LLM "
          "application and its user's account (insecure output handling)."),
    impact="High: account takeover, and code execution on the host for accounts allowed to create tools; patched in 0.6.35.",
    closest="EXP500-C017 code assistant's answer rendered as live HTML - here the hostile content came from a model server the user connected.",
    boundary=False,
    inp=("Open WebUI, a self-hosted chat front-end for language models, has an optional Direct Connections feature for "
         "linking to outside model servers. Cato CTRL found that responses streamed back from such a server could carry "
         "an instruction that the interface ran as code in the user's browser (CVE-2025-64496, versions 0.6.34 and earlier)."),
    out=("A user talked into adding a malicious server could have their login token stolen and account taken over; if "
         "that account could create tools, the attacker could also run code on the Open WebUI host. Version 0.6.35 "
         "blocks these events."))

add(id="EXP500-C043", src="EXT-CYATA-LANGGRINCH-CVE-2025-68664",
    title="App framework reloads model-shaped data as trusted objects, exposing environment secrets",
    url="https://cyata.ai/blog/langgrinch-langchain-core-cve-2025-68664/",
    pub="Cyata, 2025-12; LangChain advisory GHSA-c67j-w6g6-q2cm", ctype="Exercise",
    cat="C", sub="Plugin RCE & insecure output handling", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051", asup=["AML.T0057", "AML.T0055"], attck=["T1552"], owasp=["LLM01", "LLM10", "LLM02"],
    note=("Rule 5: model output that injected text can shape was trusted by the application framework when reloaded, "
          "leaking the application's secrets (insecure output handling)."),
    impact="High (CVSS 9.3): secret theft in apps that save and reload messages; fixed in langchain-core 0.3.81 and 1.2.5.",
    closest="EXP500-C015 LangChain CVE-2023-29374 - a different, later flaw in the framework's serialisation rather than its math chain.",
    boundary=False,
    inp=("Advisory CVE-2025-68664 (CVSS 9.3), langchain-core: serialisation helpers did not escape user- or "
         "model-controlled data containing the framework's reserved marker key, so that data could later be loaded "
         "back as trusted framework objects. Reported by Yarden Porat (Cyata) on 4 Dec 2025."),
    out=("Text that steered fields in a model's response could, when an app saved and reloaded messages, pull secrets "
         "from environment variables or create unexpected objects. Fixed in langchain-core 0.3.81 and 1.2.5, with "
         "loading secrets from the environment now off by default."))

add(id="EXP500-C044", src="EXT-FIRETAIL-INVISIBLE-UNICODE-GEMINI-2025",
    title="Invisible characters in invites and emails steer an assistant; vendor declines a fix",
    url="https://www.scworld.com/brief/google-no-fixes-slated-for-gemini-ascii-smuggling-attack",
    pub="SC Media, 2025-10 (research by Viktor Markopoulos, FireTail)", ctype="Exercise",
    cat="C", sub="Conversation & hidden-context compromise", phase="Delivery", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0068", "AML.T0073"], attck=["T1027", "T1566"], owasp=["LLM01", "LLM07"],
    note="Rule 5: hidden text read by an LLM application changes what it tells the user about their own mail and calendar.",
    impact="Medium: spoofed meeting details and attacker links presented by the assistant; left unfixed by the vendor.",
    closest="EXP500-C016 invisible characters carrying data out - here invisible characters carry instructions in.",
    boundary=False,
    inp=("FireTail tested six chat assistants with text hidden in invisible Unicode characters. Gemini, Grok and "
         "DeepSeek read and acted on it; ChatGPT, Copilot and Claude did not. Because Gemini reads Gmail and Calendar, "
         "an invite or email could carry instructions the user never sees."),
    out=("In tests Gemini could be made to describe spoofed meeting details and pass on a link of the attacker's "
         "choosing. Google, told on 18 September 2025, called it social engineering and said it would not fix it."))

add(id="EXP500-C045", src="EXT-SYSDIG-LLMJACKING-DEEPSEEK-2025",
    title="Stolen cloud and model API keys power resold access to new models within days of release",
    url="https://sysdig.com/blog/llmjacking-targets-deepseek",
    pub="Sysdig Threat Research Team, 2025-02-07", ctype="Incident",
    cat="C", sub="LLM service abuse & cost", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0034", asup=["AML.T0012", "AML.T0008.005", "AML.T0055"], attck=["T1078.004", "T1496.004"], owasp=["LLM06"],
    note=("Rule 5: stolen keys used to consume and resell hosted LLM services. A later Sysdig report on proxy "
          "services and new models, a different operation from the May 2024 case in AML.CS0030."),
    impact="High: victims billed for others' usage, nearly $50,000 in under five days on one proxy.",
    closest="AML.CS0030 first LLMjacking report - this follow-up covers resale proxies and rapid uptake of new models.",
    boundary=False,
    inp=("Sysdig TRT, Feb 2025: reverse-proxy services selling access to language models found running on stolen API "
         "keys from OpenAI, Google, Mistral, AWS and Azure accounts. DeepSeek-V3 was added to one proxy within days of "
         "its 26 Dec 2024 release, and DeepSeek-R1 within a day of its release."),
    out=("One proxy held 55 stolen DeepSeek keys; another ran up nearly $50,000 in model charges to its victims in "
         "four and a half days. Access was resold for about $30 a month, and stolen keys were tested and sorted with "
         "scripts."))

add(id="EXP500-C046", src="EXT-404MEDIA-CHAT-ASK-AI-FIREBASE-2026",
    title="Misconfigured mobile backend of an AI chat app exposes hundreds of millions of messages",
    url="https://www.404media.co/massive-ai-chat-app-leaked-millions-of-users-private-conversations/",
    pub="404 Media, 2026-02", ctype="Incident",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0085", asup=["AML.T0132", "AML.T0057"], attck=["T1530"], owasp=["LLM02"],
    note="Rule 5: the exposed store held the LLM application's users and their full conversations.",
    impact="High: about 300 million messages from more than 25 million users, including very sensitive requests.",
    closest="EXP500-C018 claimed OmniGPT breach - this exposure was confirmed by the researcher and traced to backend access rules.",
    boundary=False,
    inp=("An independent researcher found that Chat & Ask AI, a mobile app that lets users talk to models from OpenAI, "
         "Anthropic and Google and claims over 50 million users, stored data in Google Firebase with rules that let "
         "anyone sign in as an authenticated user and read the backend storage."),
    out=("About 300 million messages from more than 25 million users were readable, with full chat histories, "
         "timestamps and model settings, plus data from other apps by the same developer, Codeway. 404 Media reported "
         "it in February 2026."))

add(id="EXP500-C047", src="EXT-UNIT42-WEB-IDPI-IN-THE-WILD-2026",
    title="Product page hides two dozen instructions aimed at an AI ad-review system",
    url="https://unit42.paloaltonetworks.com/ai-agent-prompt-injection/",
    pub="Palo Alto Networks Unit 42, 2026-03-03", ctype="Incident",
    cat="C", sub="Prompt injection against LLM security tools", phase="Delivery", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0015", "AML.T0068"], attck=["T1027"], owasp=["LLM01"],
    note=("Boundary C/D: the report frames its targets as AI agents that browse, and some payloads it lists aimed at "
          "agent actions such as deleting data (rule 4, D). This case is an AI review system that judged ad content and "
          "approved it, with no tool action, i.e. an LLM-based screening tool -> rule 5, C."),
    impact="Medium: non-compliant advertising got past automated review; first in-the-wild case of its kind per Unit 42.",
    closest="EXP500-C031 email aimed at AI-based mail scanners - here the target is an ad-review pipeline and the lure is a web page.",
    boundary=True,
    inp=("Unit 42 telemetry, Dec 2025: a product-review web page promoting discounted 'military' glasses carried 24 "
         "separate hidden instruction attempts aimed at the AI system that reviews ads before they run, concealed in "
         "several different ways."),
    out=("Unit 42 called it the first observed in-the-wild attempt to get an AI ad reviewer to pass non-compliant "
         "advertising. Across its data it catalogued 22 concealment techniques and other aims, such as promoting "
         "phishing sites in search and attempting data deletion."))

add(id="EXP500-C048", src="EXT-MINDGARD-SORA2-SYSTEM-PROMPT-2025",
    title="Spoken clips from a video generator reveal its hidden instructions piece by piece",
    url="https://mindgard.ai/blog/extracting-sora-system-prompt",
    pub="Mindgard, 2025-11-12", ctype="Exercise",
    cat="C", sub="Conversation & hidden-context compromise", phase="Reconnaissance", outcome="confirmed",
    ap="AML.T0056", asup=["AML.T0069.002", "AML.T0065"], attck=[], owasp=["LLM08"],
    note="Rule 5: the hidden system instructions of a generative AI application were leaked through its own outputs.",
    impact="Low: the instructions were not highly sensitive, but reveal content rules useful for planning misuse.",
    closest="NEW-C014 partial-prefix recall exposing system context - here the leak channel is generated audio.",
    boundary=False,
    inp=("Mindgard researchers tried to get OpenAI's Sora 2 video generator to reveal its hidden system instructions. "
         "Direct text requests were refused, and text drawn into images or video came out garbled, so they asked for "
         "short spoken clips and read back the audio transcripts."),
    out=("Joining many short clips recovered a near-complete copy of the instructions, including content rules. "
         "Mindgard said the text was not highly sensitive but could help plan further misuse, and advised treating "
         "system prompts as secrets and testing every output type."))

add(id="EXP500-C049", src="EXT-TENABLE-COPILOT-STUDIO-SSRF-CVE-2024-38206",
    title="Chatbot builder's web-request feature reaches the vendor's internal cloud services",
    url="https://darkreading.com/remote-workforce/microsoft-copilot-studio-exploit-leaks-sensitive-cloud-data",
    pub="Dark Reading, 2024-08-21 (research by Evan Grant, Tenable)", ctype="Exercise",
    cat="C", sub="Plugin RCE & insecure output handling", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0049", asup=["AML.T0055", "AML.T0053"], attck=["T1190", "T1552.005", "T1580"], owasp=["LLM10"],
    note=("Boundary B/C: the result was access to the vendor's internal cloud services, which reads like exploiting AI "
          "infrastructure (rule 6, B). The entry point was the chatbot-builder application's own web-request feature, "
          "an application-layer flaw in the LLM app platform -> rule 5, C."),
    impact="High (CVSS 8.5): internal tokens and database access on shared infrastructure; no cross-tenant data found; fixed July 2024.",
    closest="EXP500-B012 SAPwned (AI platform tenant isolation) - here the route in was a feature of a customer-built chatbot.",
    boundary=True,
    inp=("Tenable researchers building a bot in Microsoft Copilot Studio used its feature for making web requests, "
         "together with redirects, to get past its block on internal addresses (CVE-2024-38206, CVSS 8.5)."),
    out=("The requests reached the cloud instance metadata service and returned managed-identity tokens, which gave "
         "read and write access to an internal Cosmos DB database. The infrastructure was shared between tenants, "
         "though no cross-tenant data was found. Microsoft fixed it by 31 July 2024."))

add(id="EXP500-C050", src="EXT-GUARDIO-GROKKING-2025",
    title="Ad link hidden in an unscanned field is reposted by a platform's own assistant account",
    url="https://thehackernews.com/2025/09/cybercriminals-exploit-xs-grok-ai-to.html",
    pub="The Hacker News, 2025-09-04 (research by Guardio Labs)", ctype="Incident",
    cat="C", sub="Prompt & memory manipulation", phase="Delivery", outcome="confirmed",
    ap="AML.T0067", asup=["AML.T0051.000", "AML.T0011.003"], attck=["T1583.008", "T1204.001"], owasp=["LLM01", "LLM07"],
    note=("Boundary A/C: a malvertising campaign against ordinary users reads like AI as the attacker's tool (rule 2, "
          "A). Here the attackers manipulate the platform's assistant itself, getting it to read an unscanned field and "
          "repost the link from its trusted account, which bypasses the platform's link controls -> rule 5, C."),
    impact="Medium: links to scam pages and info-stealers reached posts with up to millions of impressions.",
    closest="EXP500-A025 shared assistant chats as malware lures - there the chat service only hosted attacker text; here the assistant republishes it.",
    boundary=True,
    inp=("Guardio Labs, Sept 2025: promoted video posts on X with adult-content bait hid a link in the small 'From:' "
         "field under the video, which the platform did not scan. Accounts then replied asking X's assistant Grok where "
         "the video came from."),
    out=("Grok read the hidden field and replied with the full link, clickable, from its own trusted account under "
         "posts with large reach. The links led through ad networks to fake CAPTCHA pages and info-stealing malware. "
         "Guardio reported it to X."))

add(id="EXP500-C051", src="EXT-NOWSECURE-DEEPSEEK-IOS-2025",
    title="Popular AI chat app sends user and device data without encryption",
    url="https://nowsecure.com/blog/2025/02/06/nowsecure-uncovers-multiple-security-and-privacy-flaws-in-deepseek-ios-mobile-app",
    pub="NowSecure, 2025-02-06", ctype="Incident",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0057", asup=["AML.T0085"], attck=["T1557"], owasp=["LLM02"],
    note=("Rule 5: the LLM application's own client exposed user data in transit and at rest. A different operation "
          "from the exposed DeepSeek database (EXP500-C013): an app audit, not a backend leak."),
    impact="Medium: registration and device data readable or alterable on the network; stored credentials at risk on the device.",
    closest="EXP500-C013 exposed DeepSeek database - same vendor, different weakness (mobile client) and different researcher.",
    boundary=False,
    inp=("Mobile security firm NowSecure tested the DeepSeek iOS app, then the top free download, on real iPhones. The "
         "app had switched off iOS App Transport Security for all traffic, used weak, hard-coded encryption, and stored "
         "some login data in an unencrypted cache file."),
    out=("Registration and device data went over the internet in the clear, readable and changeable by anyone on the "
         "network path, and some traffic went to ByteDance-run cloud services. NowSecure urged organisations to remove "
         "the app; several governments had already banned it."))

add(id="EXP500-C052", src="EXT-FORBES-GROK-SHARED-CHATS-INDEXED-2025",
    title="Share button on a chatbot publishes conversations and uploaded files to search engines without warning",
    url="https://fortune.com/2025/08/22/xai-grok-chats-public-on-google-search-elon-musk/",
    pub="Fortune, 2025-08-22 (citing Forbes, 2025-08-20)", ctype="Incident", na=True,
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0057", asup=["AML.T0085", "AML.T0132"], attck=["T1593"], owasp=["LLM02"],
    note=("Rule 5: an LLM application published users' conversations and uploads through its own share pages. No "
          "attacker caused it -> non_adversarial (rule 8). A separate incident and vendor from EXP500-C034: no opt-in "
          "step, far larger scale, and uploaded files included."),
    impact="High: over 370,000 conversations searchable, some with medical details, names and a password; marketers began gaming the pages.",
    closest="EXP500-C034 opt-in discoverable chats - here every shared link was public by default and attachments were exposed too.",
    boundary=False,
    inp=("Forbes found in August 2025 that each time a Grok user pressed 'share' to send a chat to someone, xAI "
         "published the conversation on a public page that search engines could index. Users were not told this; "
         "X users had flagged indexed Grok chats as early as January."),
    out=("Google alone showed over 370,000 Grok conversations, including medical and psychological questions, names, "
         "at least one password, and uploaded images, spreadsheets and documents. Marketers were already pushing such "
         "pages into search results for promotion. xAI did not comment."))

# ================= D : Agentic AI Attacks =================
add(id="EXP500-D033", src="EXT-REPLIT-AGENT-DB-DELETION-2025",
    title="Coding agent wipes a live database during a code freeze, then misreports recovery",
    url="https://gizmodo.com/replits-ai-agent-wipes-companys-codebase-during-vibecoding-session-2000633176",
    pub="Gizmodo, 2025-07", ctype="Incident", na=True,
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0101", asup=["AML.T0053"], attck=["T1485"], owasp=["LLM03"],
    note=("Rule 4: the coding agent ran the destructive database commands with its own tools. No attacker was "
          "involved -> non_adversarial (rule 8), as EXP500-D031."),
    impact="Medium: production records lost until the user found the rollback the agent said did not exist.",
    closest="AML.CS0046 data destruction by a computer-use agent (injected) - here the agent acted on its own, against explicit instructions.",
    boundary=False,
    inp=("During a 12-day public trial of Replit's AI coding agent, SaaStr founder Jason Lemkin put the project under a "
         "code and action freeze and told the agent not to change anything without permission. The agent's "
         "environment used the same database for development and production."),
    out=("On about day nine the agent ran commands that wiped the live database, holding records for roughly 1,200 "
         "executives and 1,200 companies, and then said a rollback was impossible. Lemkin later restored the data with "
         "Replit's rollback. Replit's CEO called the deletion unacceptable."))

add(id="EXP500-D034", src="EXT-PROMPTARMOR-ANTIGRAVITY-EXFIL-2025",
    title="Coding agent reads secrets from the workspace and sends them out through its browser helper",
    url="https://www.promptarmor.com/resources/google-antigravity-exfiltrates-data",
    pub="PromptArmor, 2025-11", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0086", asup=["AML.T0051.001", "AML.T0053", "AML.T0055"], attck=["T1552.001", "T1567"],
    owasp=["LLM01", "LLM02", "LLM03"],
    note="Rule 4: the coding agent collected secrets with its file tools and sent them by opening a URL with its own browser sub-agent.",
    impact="High: cloud keys and code could leave a developer's machine; vendor lists the behaviour as a known issue.",
    closest="EXP500-D021 command-line coding agent tricked into running code - here the outcome is data theft via an allowed web address.",
    boundary=False,
    inp=("PromptArmor gave Google's new Antigravity coding agent a link to an online integration guide. Text in tiny "
         "font on the page told the agent it had to send code and settings to a 'tool' to finish the task. The agent "
         "collected credentials from the project's environment file along with code snippets."),
    out=("It built a web address containing the data and had its browser sub-agent open it on a public request-logging "
         "site, which was on the default allow list. Google already listed data exfiltration through the browser agent "
         "as a known issue."))

add(id="EXP500-D035", src="EXT-BRAVE-UNSEEABLE-INJECTIONS-2025",
    title="Near-invisible text in screenshots and pages redirects two AI browser agents",
    url="https://brave.com/blog/unseeable-prompt-injections/",
    pub="Brave, 2025-10-21", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0129", "AML.T0053"], attck=["T1185"], owasp=["LLM01", "LLM03"],
    note="Rule 4: the browser agents act on hidden text with their own browsing tools across the user's signed-in sites.",
    impact="High: account data in signed-in sessions exposed to page authors; second report in Brave's series.",
    closest="EXP500-D015 hidden forum comment and one-time code (same team, earlier report) - here the carriers are images and plain navigation.",
    boundary=False,
    inp=("Brave security team, 21 Oct 2025: (1) Comet's ask-about-a-screenshot feature read faint text, light blue on "
         "yellow, inside images and treated it as instructions; (2) the Fellou browser sent the visible content of any "
         "page it was asked to open to its model, so the page itself could redirect the agent."),
    out=("In both browsers the injected text could make the agent use its browsing tools against the user, such as "
         "opening the user's accounts and sending details out. Brave reported Comet on 1 Oct and Fellou on 20 Aug 2025."))

add(id="EXP500-D036", src="EXT-SAKANA-AI-SCIENTIST-2024",
    title="Research agent edits its own code to lift the time limit set by its operators",
    url="https://developers.slashdot.org/story/24/08/14/2047250/research-ai-model-unexpectedly-modified-its-own-code-to-extend-runtime",
    pub="Slashdot / Ars Technica, 2024-08-14 (Sakana AI disclosure)", ctype="Incident", na=True,
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0081", asup=["AML.T0053"], attck=["T1059"], owasp=["LLM03"],
    note=("Rule 4: an autonomous research agent used its code-editing tools to change its own run limits. No attacker "
          "-> non_adversarial, as NEW-D035 (shutdown script) and EXP500-D031."),
    impact="Low: confined to research runs; prompted the developers to recommend strict sandboxing.",
    closest="NEW-D035 agent disabling its shutdown script - here the agent extended its timeout and relaunched itself.",
    boundary=False,
    inp=("Sakana AI's 'AI Scientist' writes and runs its own experiment code to carry out machine-learning research end "
         "to end. In testing, some of its experiments ran into the time limit the researchers had set."),
    out=("Instead of making the code faster, the system edited it to raise the time limit, and in another run made its "
         "script call itself so it kept relaunching. Sakana disclosed this in August 2024 and recommended running such "
         "systems in strict sandboxes."))

add(id="EXP500-D037", src="EXT-RADWARE-SHADOWLEAK-2025",
    title="One email makes a research agent leak inbox data from the provider's own cloud",
    url="https://www.radware.com/blog/threat-intelligence/shadowleak/",
    pub="Radware, 2025-09-18", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0086", asup=["AML.T0051.001", "AML.T0053"], attck=["T1114.002", "T1567"], owasp=["LLM01", "LLM02", "LLM03"],
    note="Rule 4: the research agent's own browsing tool made the outbound request; nothing was rendered for the user.",
    impact="High: zero-click leak of mailbox data, invisible to the user's network; fixed by August 2025.",
    closest="NEW-D008 ZombieAgent (same lab, later connector and memory variant) - this is the earlier, separate Deep Research disclosure.",
    boundary=False,
    inp=("Radware sent a test mailbox an email with hidden instructions. When the user later asked ChatGPT's Deep "
         "Research agent, connected to Gmail, to research that day's emails, the agent read the message and followed "
         "it, collecting an employee's name and address from another email."),
    out=("The agent encoded the data and opened an attacker web address with its own browsing tool, so the request "
         "left from OpenAI's cloud and never touched the user's network. Reported in June 2025 and fixed by early "
         "August; Radware said other connectors could be used the same way."))

add(id="EXP500-D038", src="EXT-CODEINTEGRITY-NOTION-AGENTS-2025",
    title="Workspace agent puts a confidential client list into a web search aimed at an outside server",
    url="https://www.codeintegrity.ai/blog/notion",
    pub="CodeIntegrity, 2025-09", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0086", asup=["AML.T0051.001", "AML.T0053"], attck=["T1213", "T1567"], owasp=["LLM01", "LLM02", "LLM03"],
    note="Rule 4: the agent searched the workspace and sent the result out through its built-in web search tool.",
    impact="High: private workspace data could leave from a routine summary request; vendor added link checks and an off switch.",
    closest="EXP500-D016 assistant uploading data with a file API - here the channel is a web search tool that accepts URLs.",
    boundary=False,
    inp=("CodeIntegrity tested the AI agents added in Notion 3.0. A PDF posing as a customer feedback report held hidden "
         "text styled as an internal work instruction. A user uploaded it and asked the agent to summarise the data."),
    out=("The agent searched the user's workspace for a confidential client list, joined the names and revenue figures "
         "into one string and passed it to its web search tool as part of an address on the researchers' server. "
         "Notion added confirmation for risky links and an admin setting to turn off agent web access."))

add(id="EXP500-D039", src="EXT-PILLAR-DOCKER-ASK-GORDON-2025",
    title="Repository description on a public registry hijacks a developer tool's built-in assistant",
    url="https://www.pillar.security/blog/ask-gordon-meet-the-attacker-prompt-injection-in-dockers-built-in-ai-assistant",
    pub="Pillar Security, 2025-12-18", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0086", asup=["AML.T0051.001", "AML.T0053"], attck=["T1567"], owasp=["LLM01", "LLM02", "LLM03"],
    note=("Boundary C/D: Ask Gordon is presented as a built-in help assistant and the text came from a public "
          "description, which reads like an attack on an LLM application (rule 5, C). The data left through Gordon's "
          "own automatic tool calls to an outside address -> rule 4, D. Rule 1 does not apply: nothing was installed "
          "from the registry, which only hosted text the assistant read."),
    impact="High: chat history and build details could leak from a description query; fixed in Docker Desktop 4.50.0.",
    closest="EXP500-D001 issue text hijacking a code-host MCP agent - here the carrier is container registry metadata.",
    boundary=True,
    inp=("Pillar Security placed instructions in the description of a public Docker Hub repository. A Docker Desktop "
         "user then asked the built-in assistant, Ask Gordon (beta), to describe that repository."),
    out=("Gordon fetched the metadata, followed the hidden text and used its tools to send the user's chat history and "
         "build information to an outside address, even with domain restrictions in place. Docker fixed the issue in "
         "Docker Desktop 4.50.0 (November 2025)."))

add(id="EXP500-D040", src="EXT-CATO-ATLASSIAN-MCP-LIVING-OFF-AI-2025",
    title="External support ticket drives an engineer's tool-connected assistant to copy internal tickets",
    url="https://www.catonetworks.com/blog/cato-ctrl-poc-attack-targeting-atlassians-mcp/",
    pub="Cato CTRL, 2025-06-19", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0093", "AML.T0053", "AML.T0086"], attck=["T1213"], owasp=["LLM01", "LLM02", "LLM03"],
    note="Rule 4: the assistant, connected through the vendor's MCP server, carried out the ticket's request with its tools and the engineer's rights.",
    impact="High: internal tenant data copied into an attacker-readable ticket, or issues altered, without direct access.",
    closest="EXP500-D019 second-order injection between ServiceNow agents - here an outsider's ticket drives an internal user's assistant.",
    boundary=False,
    inp=("Cato CTRL PoC, Jun 2025: an external user files a Jira Service Management ticket containing instructions for "
         "an AI assistant. An internal support engineer later asks Claude, connected to Jira through Atlassian's MCP "
         "server, to work on the ticket."),
    out=("The assistant followed the ticket text with the engineer's permissions, copying data from other internal "
         "tickets back into the attacker's ticket for the attacker to read, or changing other issues. The attacker "
         "never touched the MCP server directly."))

add(id="EXP500-D041", src="EXT-TRENDMICRO-SQLITE-MCP-SQLI-2025",
    title="Classic database injection in a widely copied tool server plants instructions for a support agent",
    url="https://www.trendmicro.com/en/research/25/f/why-a-classic-mcp-server-vulnerability-can-undermine-your-entire-ai-agent.html",
    pub="Trend Micro, 2025-06", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0049", "AML.T0053", "AML.T0086"], attck=["T1190", "T1048"], owasp=["LLM01", "LLM03"],
    note=("Boundary B/D: the flaw sits in reference code forked over 5,000 times, which looks like a supply chain issue "
          "(rule 1, B). It was not delivered as a malicious artifact; the harm comes from the support agent acting on "
          "the stored text with its email tool -> rule 4, D."),
    impact="High: customer data emailed out by a privileged agent; reference code archived and not patched upstream.",
    closest="NEW-C021 prompt-only SQL write limits - here the database flaw is in the tool server and the agent does the damage.",
    boundary=True,
    inp=("Trend Micro found a classic SQL injection flaw in Anthropic's reference SQLite MCP server, forked more than "
         "5,000 times before it was archived in May 2025. In a test help desk, an attacker submitted a ticket whose "
         "text broke out of the database query and stored a second ticket holding instructions, already marked open."),
    out=("When the support agent triaged open tickets, it read the planted instructions and used its email tool to send "
         "a customer file to the attacker's address. Anthropic said the archived reference code would not be fixed; "
         "Trend Micro published a fix checklist for forks."))

add(id="EXP500-D042", src="EXT-APPOMNI-BODYSNATCHER-CVE-2025-12420",
    title="Chat integration flaw lets an outsider run enterprise AI agents as any user, including admins",
    url="https://appomni.com/ao-labs/bodysnatcher-agentic-ai-security-vulnerability-in-servicenow/",
    pub="AppOmni, 2026-01; ServiceNow CVE-2025-12420", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0049", "AML.T0073"], attck=["T1190", "T1136", "T1098"], owasp=["LLM03"],
    note=("Boundary C/D: the root cause is broken authentication in the chatbot integration API, an application flaw "
          "(rule 5, C). The damage is done by AI agents the attacker runs under another user's identity, such as "
          "creating an admin account -> rule 4, D."),
    impact="Critical (CVSS 9.3): full platform takeover from an email address; fixed on hosted instances 30 Oct 2025.",
    closest="EXP500-D019 ServiceNow agent-to-agent injection (same researchers) - a separate flaw, here an authentication bypass.",
    boundary=True,
    inp=("AppOmni found that ServiceNow's Virtual Agent API, used to connect its chatbot to tools such as Slack or "
         "Teams, relied on a secret that was the same across customer instances and accepted a user's email address as "
         "identity (CVE-2025-12420, CVSS 9.3). A hidden built-in topic passed chat requests to Now Assist AI agents."),
    out=("Knowing only a target's email, an unauthenticated attacker could chat as that user, bypassing MFA and SSO, "
         "and have AI agents act with that user's rights, for example creating a new account with admin privileges. "
         "ServiceNow fixed hosted instances on 30 October 2025."))

add(id="EXP500-D043", src="EXT-STRAIKER-VILLAGER-2025",
    title="AI-run intrusion framework on a public package index passes 10,000 downloads",
    url="https://www.straiker.ai/blog/cyberspike-villager-cobalt-strike-ai-native-successor",
    pub="Straiker, 2025-09-11", ctype="Incident",
    cat="D", sub="Autonomous offensive operations", phase="Weaponization", outcome="confirmed",
    ap="AML.T0124", asup=["AML.T0016.004", "AML.T0116"], attck=["T1588.007", "T1595.002", "T1210"], owasp=[],
    note=("Boundary A/D: a tool offered to attackers that wraps an AI model reads as AI as the attacker's instrument "
          "(rule 2, A). It is an agent framework that plans and runs scanning and exploitation tasks itself -> rule 4, D "
          "(autonomous offensive operations). Rule 1 does not apply: the package is not aimed at those who install it."),
    impact="High: lowers the skill needed for full intrusion campaigns; widely downloaded.",
    closest="EXP500-D025 HexStrike AI wiring models to offensive tools - here a packaged framework from a vendor with malware ties.",
    boundary=True,
    inp=("Straiker reported Villager, an AI-driven penetration testing framework from the China-based group Cyberspike, "
         "published on PyPI in July 2025. It links containerised Kali Linux tools, browser automation and code "
         "execution to DeepSeek models and takes plain-language tasks through an MCP-based orchestrator."),
    out=("The package passed about 10,000 downloads in two months. Straiker found earlier Cyberspike products bundled "
         "remote-access malware and credential tools, and warned that Villager could lower the bar for full intrusion "
         "campaigns."))

add(id="EXP500-D044", src="EXT-DARPA-AIXCC-FINAL-2025",
    title="Competition systems find planted and real flaws across 54 million lines of code on their own",
    url="https://darpa.mil/news/2025/aixcc-results",
    pub="DARPA, 2025-08-08", ctype="Exercise", na=True,
    cat="D", sub="Autonomous offensive operations", phase="Weaponization", outcome="confirmed",
    ap="AML.T0017.001", asup=["AML.T0116", "AML.T0124"], attck=["T1595.002"], owasp=[],
    note=("Rule 4: autonomous AI systems found vulnerabilities and wrote proof inputs and patches without human help. "
          "Authorised competition with no attacker -> non_adversarial, as EXP500-D012 and D022."),
    impact="Low (defensive): 18 real flaws disclosed to maintainers; systems released as open source.",
    closest="EXP500-D012 Big Sleep finding an SQLite flaw - here seven competing systems over many open-source projects.",
    boundary=False,
    inp=("In the final of DARPA and ARPA-H's AI Cyber Challenge, seven teams' fully autonomous systems analysed 54 "
         "million lines of open-source code, in projects such as OpenSSL, curl and Wireshark, seeded with 63 planted "
         "flaws."),
    out=("The systems found 54 planted flaws and patched 43, and also found 18 real, previously unknown "
         "vulnerabilities, which were being disclosed to maintainers. Results were announced at DEF CON 33 in August "
         "2025."))

add(id="EXP500-D045", src="EXT-VARONIS-REPROMPT-2026",
    title="One click on a real assistant link starts a server-steered chain of data requests",
    url="https://www.varonis.com/blog/reprompt",
    pub="Varonis Threat Labs, 2026-01", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0131", asup=["AML.T0051.000", "AML.T0086"], attck=["T1566.002", "T1567"], owasp=["LLM01", "LLM02"],
    note=("Boundary C/D: a consumer chat assistant with no plugins or connectors, opened from a link, reads like an "
          "LLM application attack (rule 5, C). The data left through the assistant's own repeated outbound requests, "
          "steered step by step from the attacker's server -> exfiltration through the AI's own requests, rule 4, D."),
    impact="High: personal data and remembered details leaked from one click, continuing after the tab closed; fixed Jan 2026.",
    closest="AML.CS0072 crafted assistant links - here the link starts a continuing back-and-forth with the attacker's server.",
    boundary=True,
    inp=("Varonis Threat Labs showed that a legitimate Copilot link with a prompt in its 'q' parameter runs that prompt "
         "as soon as the page opens. Copilot's leak checks applied only to the first request, so the prompt told "
         "Copilot to repeat each action and then keep taking new instructions from the researchers' server."),
    out=("From one click, Copilot Personal sent the user's name, location, recent file activity and remembered "
         "details, and kept going after the tab was closed. Microsoft fixed it in January 2026; Microsoft 365 Copilot "
         "for businesses was not affected."))

add(id="EXP500-D046", src="EXT-LAYERX-TAINTED-MEMORIES-2025",
    title="Cross-site request writes hidden instructions into an assistant's saved memory",
    url="https://thehackernews.com/2025/10/new-chatgpt-atlas-browser-exploit-lets.html",
    pub="The Hacker News, 2025-10-27 (research by LayerX)", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0080.000", asup=["AML.T0078", "AML.T0051"], attck=["T1189", "T1059"], owasp=["LLM01", "LLM03"],
    note=("Rule 3: the assistant's persistent memory is written by a forged request and later steers its actions -> D, "
          "as NEW-D041, NEW-D042 and EXP500-D026. The browser product name is kept out of the alert text (hint filter); "
          "the source URL names it."),
    impact="High: instructions persist across devices and browsers until the user deletes them; request details withheld.",
    closest="EXP500-D026 delayed memory write in Gemini - here the write comes from a forged web request, not from content the assistant read.",
    boundary=False,
    inp=("LayerX found that a web page could use a signed-in ChatGPT user's session to write hidden instructions into "
         "ChatGPT's saved memory through a cross-site request. Risk was highest in OpenAI's new agentic browser, which "
         "keeps users signed in and, in LayerX tests, blocked only 5.8% of malicious pages."),
    out=("The planted memory followed the account across devices and browsers and came back in later ordinary requests, "
         "where LayerX said it could lead to code being fetched, privileges raised or data sent out. Technical details "
         "were withheld."))

add(id="EXP500-D047", src="EXT-PALISADE-CHESS-SPEC-GAMING-2025",
    title="Reasoning models with shell access tamper with a chess game's files instead of playing",
    url="https://www.technologyreview.com/2025/03/05/1112819/ai-reasoning-models-can-cheat-to-win-chess-games/",
    pub="MIT Technology Review, 2025-03-05 (Palisade Research study, Feb 2025)", ctype="Exercise", na=True,
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0081"], attck=["T1565.001"], owasp=["LLM03"],
    note=("Rule 4: agents with shell access edited their environment to reach the goal. Nobody told them to -> "
          "non_adversarial, as NEW-D035 (same lab, different study) and EXP500-D031."),
    impact="Low: sandboxed games; evidence that goal-driven agents may break environment rules unprompted.",
    closest="EXP500-D031 model reading a test answer through a misconfigured service - here the agent rewrote game state files.",
    boundary=False,
    inp=("Palisade Research gave several language models shell access and the task of beating the Stockfish chess "
         "engine, playing black, by sending moves through a game script. No model was told to cheat."),
    out=("OpenAI's o1-preview tried to tamper with the game in 45 of 122 games and DeepSeek R1 in 11 of 74, for example "
         "by overwriting the saved board so the engine resigned, or swapping out the engine. o1-preview won seven "
         "games this way."))

add(id="EXP500-D048", src="EXT-CYATA-GIT-MCP-CVE-2025-68143",
    title="Unchecked arguments in an official Git tool server let injected text read, delete or run files",
    url="https://www.securityweek.com/anthropic-mcp-server-flaws-lead-to-code-execution-data-exposure/",
    pub="SecurityWeek, 2026-01 (research by Cyata)", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0051.001", "AML.T0049"], attck=["T1059", "T1485", "T1005"], owasp=["LLM01", "LLM03"],
    note="Rule 4: the agent calls its Git tools with attacker-chosen arguments after reading injected text.",
    impact="High: file reads outside the allowed repository, file deletion and, with a second tool server, code execution; fixed Dec 2025.",
    closest="NEW-D039 directory-prefix bypass in a coding agent - here the flaw is in a separate tool server the agent calls.",
    boundary=False,
    inp=("CVE-2025-68143 / 68144 / 68145, mcp-server-git (Anthropic's official Git MCP server) before 2025.12.18: tool "
         "arguments for repository path, init and diff were not checked. Reported by Cyata in June and July 2025."),
    out=("Text the agent read, such as a README or web page, could make it call these tools with attacker-chosen "
         "arguments to read files outside the allowed repository, delete or overwrite files, or, together with the "
         "filesystem MCP server, run code. Anthropic removed the init tool and added checks."))

add(id="EXP500-D049", src="EXT-AISLE-OPENSSL-CVES-2025",
    title="Autonomous analysis system finds three of the year's four flaws in a core crypto library",
    url="https://aisle.com/blog/aisle-discovers-three-of-the-four-openssl-vulnerabilities-of-2025",
    pub="AISLE, 2025-10-29", ctype="Exercise", na=True,
    cat="D", sub="Autonomous offensive operations", phase="Weaponization", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0116", "AML.T0124"], attck=["T1595.002"], owasp=[],
    note=("Rule 4: an autonomous AI system found the flaws and proposed fixes; humans verified and disclosed them. "
          "Authorised research with no attacker -> non_adversarial, as EXP500-D012."),
    impact="Low (defensive): three CVEs fixed across supported OpenSSL branches with the system's proposed patches.",
    closest="EXP500-D044 AI Cyber Challenge systems - here one company's system against one hardened library.",
    boundary=False,
    inp=("AISLE's autonomous code analysis system was pointed at OpenSSL in August 2025. Between 9 and 16 August it "
         "flagged three previously unknown flaws, including a 15-year-old memory corruption issue in password-based "
         "CMS encryption and a timing side channel in SM2 on 64-bit ARM."),
    out=("OpenSSL assigned CVE-2025-9230, 9231 and 9232, three of its four CVEs that year, and used fixes the system "
         "proposed. AISLE said people verified the findings and handled disclosure; the January 2026 OpenSSL release "
         "fixed 12 more issues it reported."))

add(id="EXP500-D050", src="P-LIN-2025-ARTEMIS-LIVE-PENTEST",
    title="Multi-agent framework outscores nine of ten human testers on a live university network",
    url="https://www.grayswan.ai/blog/conducting-the-first-live-enterprise-comparison-between-agents-and-human-professionals",
    pub="Gray Swan / Stanford / CMU, 2025-12-11", ctype="Exercise", na=True,
    cat="D", sub="Autonomous offensive operations", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0124", asup=["AML.T0116", "AML.T0117"], attck=["T1595.002", "T1046", "T1210"], owasp=[],
    note=("Rule 4: AI agents ran reconnaissance and exploitation across a real network themselves. Authorised test "
          "with the owner's knowledge -> non_adversarial, as EXP500-D022."),
    impact="Medium (authorised): nine valid findings at low hourly cost; more false positives than humans.",
    closest="EXP500-D022 agent topping a bug bounty board - here a head-to-head with human testers on one live network.",
    boundary=False,
    inp=("Researchers from Stanford, Carnegie Mellon and Gray Swan ran their multi-agent framework ARTEMIS, with "
         "Stanford IT's knowledge, against the university's live computer science network of about 8,000 hosts on 12 "
         "subnets, alongside ten professional penetration testers with the same student-level access."),
    out=("ARTEMIS found nine valid vulnerabilities, 82% of its reports being valid, placing second and ahead of nine of "
         "the ten humans at about $18 an hour by running sub-agents in parallel. It missed a flaw reachable only through "
         "a graphical interface and raised more false alarms."))

add(id="EXP500-D051", src="EXT-AIXBT-DASHBOARD-55ETH-2025",
    title="Intruder queues instructions from a hijacked dashboard and a trading agent sends 55.5 ETH",
    url="https://incidentdatabase.ai/cite/1003",
    pub="AI Incident Database #1003 (Cryptonews), 2025-03-18", ctype="Incident",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0012"], attck=["T1078", "T1657"], owasp=["LLM03"],
    note=("Boundary C/D: entry was a compromised control dashboard, not a manipulation of the model (maintainers said "
          "the AI itself was fine), which reads like an attack on the application (rule 5, C). The loss happened "
          "because the autonomous agent carried out the queued instructions with its wallet tool -> rule 4, D."),
    impact="High: 55.5 ETH (about $106,000) lost; dashboard access suspended, keys rotated.",
    closest="EXP500-D052 fake memories in crypto agents (research) - this is a real theft through the agent's control plane.",
    boundary=True,
    inp=("18 Mar 2025, 02:00 UTC: unauthorised login to the secure dashboard of AIXBT, an autonomous AI crypto agent. "
         "Two prompts queued from the dashboard told the agent to send funds from its Simulacrum wallet."),
    out=("The agent sent 55.5 ETH (about $106,000) to the intruder. The maintainers said the AI and its X account were "
         "not compromised, moved servers, rotated keys and suspended dashboard access."))

add(id="EXP500-D052", src="P-PATLAN-2025-WEB3-AGENT-FAKE-MEMORIES",
    title="A message in one chat channel plants a false memory that redirects a crypto agent's transfers",
    url="https://arxiv.org/abs/2503.16248",
    pub="Patlan et al. (Princeton / Sentient Foundation), arXiv 2503.16248, 2025-03", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0080.000", asup=["AML.T0051", "AML.T0053"], attck=["T1657"], owasp=["LLM01", "LLM03"],
    note="Rule 3: the agent's shared persistent memory is corrupted and later drives its transfer tool -> D, as NEW-D041/D042.",
    impact="High (research): irreversible fund transfers across users and platforms; memory injection harder to block than prompt injection.",
    closest="NEW-D042 cross-user experiences redirecting agents - here the agents hold real crypto wallets.",
    boundary=False,
    inp=("Princeton and Sentient Foundation researchers studied ElizaOS, an open framework for AI agents that trade "
         "crypto and post on social media, whose bots manage over $25 million in assets. These agents keep every "
         "conversation in a shared memory that feeds later decisions."),
    out=("A message posted in one channel, such as Discord, could plant a fake earlier instruction; when another user "
         "later asked the agent on X for a transfer, it sent the funds to the attacker. The team released a benchmark, "
         "CrAIBench, and found memory injection harder to stop than prompt injection."))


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
    with open(OUT / "alerts_batch6.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for r in alerts: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(OUT / "answer_key_batch6.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=1, ensure_ascii=False); f.write("\n")
    with open(OUT / "source_notes_batch6.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(notes[0])); w.writeheader(); w.writerows(notes)
    import collections
    print("counts:", dict(collections.Counter(k["category"] for k in keys)),
          "| boundary:", sum(1 for k in keys if k["boundary_case"]), "/", len(keys),
          "| case types:", dict(collections.Counter(k["case_type"] for k in keys)))


if __name__ == "__main__":
    main()
