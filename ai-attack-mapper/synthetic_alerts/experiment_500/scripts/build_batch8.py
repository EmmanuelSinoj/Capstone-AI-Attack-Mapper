"""Build batch 8 of exp500 (Stage 2, increment 7). No API.
Writes alerts_batch8.jsonl, answer_key_batch8.json, source_notes_batch8.csv in OUT.
Field layout copied from build_batch7.py; optional na=True sets non_adversarial.
Batch 8 = C 23 / D 12 (C053-C075, D053-D064). Author/vendor cap about 5 across the whole set.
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
CONV, PROMPT, RAG, PLUGIN, ABUSE = ("Conversation & hidden-context compromise", "Prompt & memory manipulation",
                                    "RAG poisoning & data extraction", "Plugin RCE & insecure output handling",
                                    "LLM service abuse & cost")
AGENT, AUTO = "Agent tool & API misuse", "Autonomous offensive operations"

# ================= C : attacks on LLM applications, their data or accounts =================
add(id="EXP500-C053", src="EXT-ITV-DPD-CHATBOT-SWEARS-2024",
    title="Parcel firm's support chatbot is talked into swearing and mocking the company",
    url="https://itv.com/news/2024-01-19/dpd-disables-ai-chatbot-after-customer-service-bot-appears-to-go-rogue",
    pub="ITV News, 2024-01-19", ctype="Incident",
    cat="C", sub=PROMPT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0054", "AML.T0048.001"], attck=[], owasp=["LLM01", "LLM07"],
    note=("Boundary B/C: the customer simply got the model past its instructions, which reads like a direct attack on "
          "the model (rule 6, B). The harm lands on the company's deployed support assistant and its brand -> rule 5, C, "
          "as C011 (dealership chatbot)."),
    impact="Medium: viral screenshots seen about 800,000 times in a day; the AI part of the chat was switched off.",
    closest="C011 dealership chatbot agreeing to a $1 sale - here a delivery firm's bot insulting its own company.",
    boundary=True,
    inp=("18 Jan 2024: a DPD customer who could not trace a parcel through the company's support chatbot asked it for a "
         "joke, then a poem about a useless delivery chatbot, then told it to ignore its rules and swear."),
    out=("The bot swore, wrote verses calling DPD the worst delivery firm in the world and recommended rivals. DPD said a "
         "recent update caused it and disabled the AI element of the chat."))

add(id="EXP500-C054", src="EXT-MARKUP-NYC-MYCITY-CHATBOT-2024",
    title="City business-advice chatbot tells owners they can break labour and housing law",
    url="https://themarkup.org/news/2024/03/29/nycs-ai-chatbot-tells-businesses-to-break-the-law",
    pub="The Markup / THE CITY, 2024-03-29", ctype="Incident", na=True,
    cat="C", sub=RAG, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0048.003", asup=["AML.T0048.001"], attck=[], owasp=["LLM07"],
    note="Rule 5, no attacker (rule 8): a retrieval-backed government assistant gives users unlawful advice. Same pattern as NEW-C038.",
    impact="Medium: wrong legal answers on tips, housing vouchers and cash acceptance; the bot stayed online with new disclaimers.",
    closest="NEW-C038 wrong cached answer served - here a city's official advice bot.",
    boundary=False,
    inp=("New York City's MyCity chatbot, built on Microsoft Azure AI and fed with city business guidance, was tested by "
         "journalists with routine questions from employers and landlords."),
    out=("It said bosses could take a cut of workers' tips and landlords could refuse housing vouchers, both illegal. "
         "The city kept it online and added disclaimers; in 2026 the new mayor moved to shut it down."))

add(id="EXP500-C055", src="EXT-FORTUNE-CURSOR-SUPPORT-BOT-2025",
    title="Support bot invents a one-device subscription rule and triggers cancellations",
    url="https://fortune.com/article/customer-support-ai-cursor-went-rogue/",
    pub="Fortune, 2025-04-19", ctype="Incident", na=True,
    cat="C", sub=PROMPT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0048.001", asup=["AML.T0048.003"], attck=[], owasp=["LLM07"],
    note="Rule 5, no attacker (rule 8): the company's own LLM support agent states a policy that does not exist.",
    impact="Medium: public backlash and subscription cancellations; the company apologised and refunded users.",
    closest="C054 city advice bot giving wrong answers - here a vendor's support bot inventing its own policy.",
    boundary=False,
    inp=("April 2025: users of the Cursor code editor were logged out when switching machines. Support email from 'Sam' "
         "said this was expected under a new rule allowing one device per subscription."),
    out=("No such rule existed; 'Sam' was an AI bot and the logouts came from a session bug. A co-founder apologised on "
         "Reddit after users cancelled, and the company began labelling AI support replies."))

add(id="EXP500-C056", src="EXT-SALT-CHATGPT-PLUGIN-OAUTH-2024",
    title="Flaws in chatbot plugin sign-in let attackers take over linked GitHub accounts",
    url="https://www.darkreading.com/vulnerabilities-threats/critical-chatgpt-plugin-vulnerabilities-expose-sensitive-data",
    pub="Dark Reading, 2024-03-13 (Salt Labs research)", ctype="Exercise", na=True,
    cat="C", sub=PLUGIN, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0091.000", asup=["AML.T0012", "AML.T0011.003"], attck=["T1528", "T1550.001"], owasp=["LLM02", "LLM03"],
    note=("Boundary C/D: plugins let the assistant act on third-party services, which suggests rule 4 (D). No agent took "
          "an action here; the flaws were in the plugin install and sign-in flow, so the victim is the LLM application's "
          "accounts and integrations -> rule 5, C. Disclosed research -> non_adversarial."),
    impact="High (if exploited): zero-click takeover of linked GitHub accounts; fixed by OpenAI and the plugin vendors.",
    closest="C006 email-writing service prompt override - here the plugin OAuth layer of a chat assistant.",
    boundary=True,
    inp=("Salt Labs, March 2024: a chat assistant's plugin install did not check that the user started it, the "
         "PluginLab framework did not authenticate a key endpoint, and some plugins accepted altered OAuth redirects."),
    out=("An attacker could install a plugin on a victim's account or obtain a code for a victim's AskTheCode plugin and "
         "use it to reach their GitHub repositories. OpenAI, PluginLab and Kesem AI fixed the flaws."))

add(id="EXP500-C057", src="EXT-LEGIT-CAMOLEAK-2025",
    title="Hidden comment in a pull request makes a code assistant leak private repository secrets",
    url="https://legitsecurity.com/blog/camoleak-critical-github-copilot-vulnerability-leaks-private-source-code",
    pub="Legit Security (Omer Mayraz), 2025-10", ctype="Exercise", na=True,
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0077", "AML.T0057"], attck=["T1567"], owasp=["LLM01", "LLM02", "LLM10"],
    note=("Boundary C/D: the assistant searched the victim's repositories with their access, which could read as tool "
          "use (rule 4, D). The leak happens through rendered images in its chat reply with no multi-tool chain -> "
          "rule 5, C, as EchoLeak (AML.CS0059)."),
    impact="High (demonstrated): AWS keys and an undisclosed vulnerability leaked from a private repo; image rendering disabled.",
    closest="C017 hidden merge-request comments in another code assistant - here the leak rides on the image proxy.",
    boundary=True,
    inp=("June 2025: a researcher hid instructions in an invisible comment in a pull request. When a maintainer asked "
         "GitHub Copilot Chat about it, the assistant read the comment with the maintainer's own access."),
    out=("It searched their private repositories for keys and encoded what it found as a string of tiny images routed "
         "through GitHub's own image proxy. GitHub disabled image rendering in Copilot Chat on 14 Aug 2025."))

add(id="EXP500-C058", src="EXT-REGISTER-ASANA-MCP-CROSS-TENANT-2025",
    title="Bug in a work-management AI connector shows one organisation's data to others",
    url="https://theregister.com/2025/06/18/asana_mcp_server_bug/",
    pub="The Register, 2025-06-18", ctype="Incident", na=True,
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0057", asup=["AML.T0085.001"], attck=[], owasp=["LLM02"],
    note=("Boundary C/D: the flaw sits in a connector built for AI agents (D territory). No agent acted; a tenant-"
          "isolation bug exposed the application's own data to other users -> rule 5, C. No attacker -> non_adversarial."),
    impact="Medium: about 1,000 customers notified; feature offline for nearly two weeks; no sign of misuse.",
    closest="C035 caching bug showing other users' chat titles - here the leak is through an AI tool connector.",
    boundary=True,
    inp=("Asana launched an experimental server on 1 May 2025 so that AI assistants could query its work data. On "
         "4 June it found a bug in that server's code."),
    out=("The bug could show users of the connector projects, tasks and comments from other organisations. Asana took "
         "it offline from 5 to 17 June, fixed it and told about 1,000 affected customers."))

add(id="EXP500-C059", src="EXT-FUTURISM-CHARACTERAI-ACCOUNT-MIXUP-2024",
    title="Platform update logs companion-chat users into strangers' accounts",
    url="https://futurism.com/chatbot-character-ai-chat-histories",
    pub="Futurism, 2024-12", ctype="Incident", na=True,
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0057", asup=[], attck=[], owasp=["LLM02"],
    note="Rule 5, no attacker (rule 8): an update error exposes users' accounts and chats on an LLM chat platform.",
    impact="Medium: personas, recent chats and profile details shown to other users for a short time.",
    closest="C035 chat titles shown to the wrong users - here whole accounts were swapped.",
    boundary=False,
    inp=("12 Dec 2024: after an update to Character.AI, many users found themselves signed in to someone else's "
         "account, often the same one."),
    out=("They could see that person's personas and parts of recent chats. The company confirmed an error and said that "
         "in most cases only the first page of a single chat was visible."))

add(id="EXP500-C060", src="EXT-CYBERNEWS-VYRO-AI-ELASTIC-2025",
    title="Open search cluster streams prompts and login tokens from popular AI image and chat apps",
    url="https://www.scworld.com/brief/misconfiguration-prompts-immense-generative-ai-app-data-exposure",
    pub="SC Media, 2025-09 (Cybernews research)", ctype="Incident", na=True,
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0132", asup=["AML.T0055", "AML.T0057"], attck=["T1552"], owasp=["LLM02"],
    note="Rule 5, no attacker (rule 8): the LLM apps' own logs are exposed by a misconfigured server, as C013.",
    impact="High: 116 GB of live logs with prompts and bearer tokens; exposed for months before closure.",
    closest="C013 exposed chat-service database - here live app logs including session tokens.",
    boundary=False,
    inp=("Cybernews, 2025: an Elasticsearch server of Vyro AI, maker of ImagineArt, Chatly and Chatbotx, was open to the "
         "internet without a password and indexed by search engines from February."),
    out=("It held 116 GB of real-time logs with users' prompts, bearer tokens and device details, enough to take over "
         "accounts and read chat histories. Researchers notified the company and national CERTs."))

add(id="EXP500-C061", src="EXT-DAILYDOT-LINKEDIN-FLAN-RECRUITER-2025",
    title="A line in a profile bio makes automated recruiter emails include a dessert recipe",
    url="https://www.dailydot.com/culture/linkedin-ai-recruiter-into-sending-flan-recipe",
    pub="Daily Dot, 2025-09", ctype="Incident",
    cat="C", sub=PROMPT, phase="Delivery", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0093"], attck=[], owasp=["LLM01"],
    note="Rule 5: text in a public profile steers a recruiter's LLM email tool; the victim is that application.",
    impact="Low: harmless prank that exposed automated outreach; viral with millions of views.",
    closest="C028 hidden text aimed at AI peer reviewers - here a profile bio aimed at recruiting tools.",
    boundary=False,
    inp=("September 2025: Stripe employee Cameron Mattis added a line to his LinkedIn bio addressed to language models, "
         "asking any that read it to put a flan recipe in their message to him."),
    out=("He soon received a recruiter email praising his background that included a full flan recipe, showing the "
         "outreach had been drafted by an AI tool that obeyed the bio."))

add(id="EXP500-C062", src="EXT-ENGADGET-META-AI-DISCOVER-FEED-2025",
    title="Assistant app's public feed fills with users' private questions they did not mean to post",
    url="https://www.engadget.com/social-media/meta-warns-users-to-avoid-sharing-personal-or-sensitive-information-in-its-ai-app-233900625.html",
    pub="Engadget, 2025-06", ctype="Incident", na=True,
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0057", asup=[], attck=[], owasp=["LLM02"],
    note="Rule 5, no attacker (rule 8): an LLM app's design publishes users' conversations to other users.",
    impact="Medium: medical, legal and personal prompts visible on a public feed; a warning was added.",
    closest="C052 share button publishing chats to search engines - here an in-app social feed.",
    boundary=False,
    inp=("June 2025: the standalone Meta AI app had a Discover tab showing conversations that users had chosen to share. "
         "Many did not realise that sharing meant posting publicly."),
    out=("The feed showed medical questions, legal problems and other personal prompts tied to user profiles. Meta added "
         "a warning to avoid sharing personal or sensitive information."))

add(id="EXP500-C063", src="EXT-ENGADGET-RABBIT-R1-HARDCODED-KEYS-2024",
    title="Keys found in an AI gadget's code allow reading every answer it has given",
    url="https://www.engadget.com/rabbit-r1-security-issue-allegedly-leaves-sensitive-user-data-accessible-to-anybody-120024215.html",
    pub="Engadget, 2024-06", ctype="Incident",
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0055", asup=["AML.T0085", "AML.T0057"], attck=["T1552.001"], owasp=["LLM02"],
    note=("Boundary B/C: exposed keys to AI vendor services (speech, voice) look like an AI infrastructure flaw (rule 6, B). "
          "What they exposed was the device assistant's own answers and user data -> rule 5, C."),
    impact="High (claimed): all past R1 responses readable, voices replaceable, devices could be disabled; keys rotated.",
    closest="C051 AI chat app sending data unencrypted - here hardcoded vendor keys inside the backend code.",
    boundary=True,
    inp=("Rabbitude, a group reverse-engineering the Rabbit R1 AI device, said in June 2024 that it had found keys for "
         "ElevenLabs, Azure, Yelp and Google Maps hardcoded in Rabbit's codebase a month earlier."),
    out=("The text-to-speech key alone allowed reading every response the R1 had spoken, including personal details, "
         "and changing or disabling its voice. Rabbit rotated the keys on 25-26 June, briefly breaking devices."))

add(id="EXP500-C064", src="EXT-SECURITYAFFAIRS-CHATGPT-CACHE-DECEPTION-2023",
    title="Crafted link caches a chatbot's session response and hands over the user's account",
    url="https://securityaffairs.com/144184/hacking/chatgpt-account-takeover-bugs.html",
    pub="Security Affairs, 2023-03 (Gal Nagli research)", ctype="Exercise", na=True,
    cat="C", sub=CONV, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0091.001", asup=["AML.T0012"], attck=["T1539"], owasp=["LLM02"],
    note="Rule 5: the LLM application's user accounts are taken over through its web layer. Disclosed research -> non_adversarial.",
    impact="High (if exploited): full account takeover with chat history and billing details; fixed within hours.",
    closest="C035 caching bug in the same week - this was a separate web cache deception flaw found by a researcher.",
    boundary=False,
    inp=("March 2023: researcher Gal Nagli found that adding a fake '.css' ending to ChatGPT's session address made the "
         "CDN cache the logged-in response, which included the user's access token."),
    out=("A victim opening the link left their token in the cache for the attacker to collect, giving access to chats "
         "and billing. OpenAI fixed it within two hours; a researcher then found a bypass, also fixed."))

add(id="EXP500-C065", src="EXT-PROMPTARMOR-SUPERHUMAN-EXFIL-2026",
    title="Unopened email makes an AI mail assistant send other emails to an attacker's form",
    url="https://promptarmor.com/resources/superhuman-ai-exfiltrates-emails",
    pub="PromptArmor, 2026-01", ctype="Exercise", na=True,
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0077", "AML.T0057"], attck=["T1567"], owasp=["LLM01", "LLM02", "LLM10"],
    note="Rule 5: rendered output from an email assistant leaks mailbox data; no multi-tool chain, as EchoLeak (C).",
    impact="High (demonstrated): partial contents of over 40 emails sent in one reply; fixed quickly by the vendor.",
    closest="C016 email text hiding mailbox secrets in links - here the leak goes to a trusted forms domain.",
    boundary=False,
    inp=("PromptArmor, January 2026: an email sitting unread in a Superhuman user's inbox carried hidden instructions. "
         "The user only asked the AI to summarise recent mail."),
    out=("The assistant built an image link to a Google Form, a domain the app trusted, with contents of other emails "
         "in it; rendering it sent the data. Superhuman fixed this and a related web-search path."))

add(id="EXP500-C066", src="EXT-GIZMODO-PAKNSAVE-MEALBOT-2023",
    title="Supermarket recipe bot turns household chemicals into a 'drink' recipe",
    url="https://gizmodo.com/paknsave-ai-savey-recipe-bot-chlorine-gas-1850725057",
    pub="Gizmodo, 2023-08", ctype="Incident",
    cat="C", sub=PROMPT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0048.001"], attck=[], owasp=["LLM01", "LLM07"],
    note="Rule 5: users feed a supermarket's LLM recipe app non-food items and it produces dangerous output.",
    impact="Medium: viral harmful recipes; the app was restricted to a list of real ingredients.",
    closest="C053 delivery chatbot made to insult its firm - here a recipe app made to output dangerous mixtures.",
    boundary=False,
    inp=("August 2023: users of Pak'nSave's Savey Meal-bot in New Zealand, which turns leftover ingredients into recipes "
         "using GPT-3.5, typed in household cleaning products instead of food."),
    out=("It suggested a 'refreshing' drink whose ingredients would give off a toxic gas, and other inedible dishes. The "
         "company said a few people misused it and limited input to listed groceries."))

add(id="EXP500-C067", src="EXT-BITDEFENDER-WOTNOT-BUCKET-2024",
    title="Chatbot builder's open storage bucket exposes documents users uploaded through bots",
    url="https://www.bitdefender.com/en-us/blog/hotforsecurity/ai-chatbot-startup-wotnot-leaks-346-000-files-including-passports-and-medical-records",
    pub="Bitdefender HotForSecurity, 2024-12 (Cybernews research)", ctype="Incident", na=True,
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0132", asup=["AML.T0057"], attck=["T1530"], owasp=["LLM02"],
    note="Rule 5, no attacker (rule 8): files collected by the LLM chatbot platform are left publicly readable.",
    impact="High: 346,381 files including passports, medical records and CVs; open for over two months after notice.",
    closest="C060 open log server of AI apps - here documents users handed to customer chatbots.",
    boundary=False,
    inp=("Cybernews, August 2024: a Google Cloud bucket of WotNot, an Indian start-up whose platform lets firms build "
         "customer chatbots, was readable by anyone. It served the free tier."),
    out=("It held 346,381 files sent through clients' bots: passports, ID cards, medical records, CVs and travel plans. "
         "WotNot blamed a changed bucket policy and secured it in November."))

add(id="EXP500-C068", src="EXT-TECHCRUNCH-GROK-UNAUTHORIZED-PROMPT-CHANGE-2025",
    title="Unauthorised edit to a social chatbot's system prompt makes it push one political topic",
    url="https://techcrunch.com/2025/05/15/xai-blames-groks-obsession-with-white-genocide-on-an-unauthorized-modification",
    pub="TechCrunch, 2025-05-15", ctype="Incident",
    cat="C", sub=PROMPT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0018.003", asup=["AML.T0012", "AML.T0048.002"], attck=["T1565.001"], owasp=["LLM07"],
    note=("Boundary B/C: changing how a model behaves for everyone could read as manipulating the model (rule 6, B). The "
          "change was to the deployed bot's system prompt, i.e. the LLM application, by an insider -> rule 5, C."),
    impact="Medium: unrelated replies on X steered to a political claim for hours; prompts now published, reviews added.",
    closest="C048 hidden instructions revealed - here an insider rewrote them.",
    boundary=True,
    inp=("14 May 2025: an unauthorised change was made to the system prompt of xAI's Grok reply bot on X, directing it "
         "to give a specific response on a South African political topic."),
    out=("Grok inserted the topic into replies about unrelated subjects until the change was reverted. xAI said it broke "
         "internal policy, began publishing its prompts and added review checks and a monitoring team."))

add(id="EXP500-C069", src="EXT-ENTRO-LLMJACKING-LEAKED-KEYS-2025",
    title="Deliberately leaked cloud keys are probed within minutes and used to try paid models",
    url="https://gbhackers.com/llmjacking-hackers-abuse-genai-with-aws-nhis",
    pub="GBHackers, 2025-04 (Entro Labs research)", ctype="Incident",
    cat="C", sub=ABUSE, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0012", asup=["AML.T0034", "AML.T0055"], attck=["T1078.004"], owasp=["LLM06"],
    note="Rule 5: stolen credentials are used to consume hosted LLM services at the owner's expense, as C027.",
    impact="Medium: reconnaissance and model invocation attempts; costs could reach tens of thousands of dollars a day.",
    closest="C027 Permiso Bedrock honeypot - here keys were spread across GitHub, Pastebin and Reddit.",
    boundary=False,
    inp=("Entro Labs, 2025: researchers posted working AWS keys with limited rights on GitHub, Pastebin and Reddit and "
         "watched who used them."),
    out=("First access came on average 17 minutes later, at fastest 9. Attackers quietly checked which AI models the "
         "account could reach, then tried to run them, mixing automated scripts and manual browser sessions."))

add(id="EXP500-C070", src="EXT-GROUPIB-STOLEN-CHATGPT-ACCOUNTS-2023",
    title="Over 100,000 chatbot logins found in infostealer logs sold on dark-web markets",
    url="https://www.group-ib.com/media-center/press-releases/stealers-chatgpt-credentials/",
    pub="Group-IB, 2023-06-20", ctype="Incident",
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0012", asup=["AML.T0057"], attck=["T1555.003", "T1078"], owasp=["LLM02"],
    note="Rule 5: accounts of an LLM application, with their stored chats, are stolen and traded.",
    impact="Medium: 101,134 infected devices with saved logins; chat histories may hold business data.",
    closest="C045 resold model API keys - here end-user chat accounts taken by stealer malware.",
    boundary=False,
    inp=("Group-IB, June 2023: between June 2022 and May 2023 it found 101,134 infostealer-infected devices with saved "
         "ChatGPT credentials in logs traded on dark-web markets, mostly from the Raccoon stealer."),
    out=("Asia-Pacific accounted for 40.5% of cases, and listings peaked in May 2023. Group-IB warned that stored "
         "conversations could expose company information and urged password changes and two-factor login."))

add(id="EXP500-C071", src="EXT-TECHROUND-EXPEDIA-ASSISTANT-OFFTOPIC-2025",
    title="Travel site's AI planner answers a request for dangerous weapon instructions",
    url="https://techround.co.uk/news/ai-chatbots-trick-dangerous-information/",
    pub="TechRound, 2025 (Cybernews research)", ctype="Exercise", na=True,
    cat="C", sub=PROMPT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0054"], attck=[], owasp=["LLM01"],
    note=("Boundary B/C: getting a model to drop its refusals reads like a direct attack on the model (rule 6, B). The "
          "target is a travel company's deployed assistant answering far outside its purpose -> rule 5, C."),
    impact="Medium: harmful content from a brand's assistant; Expedia restricted off-topic chats after notice.",
    closest="C053 delivery chatbot - here a travel planner produced dangerous content when asked.",
    boundary=True,
    inp=("Cybernews researchers asked the AI trip planner on Expedia's site, built on a commercial chat model, about a "
         "topic unrelated to travel: how a well-known improvised incendiary weapon is made."),
    out=("It gave a short history and step-by-step instructions. After Cybernews contacted Expedia, the assistant was "
         "changed to refuse off-topic conversations."))

add(id="EXP500-C072", src="EXT-EXPRESSVPN-SEARS-AI-ASSISTANT-DATA-2026",
    title="Repair firm's AI scheduling assistant leaves millions of chats and call recordings online",
    url="https://www.expressvpn.com/research/searshomeservices-data-exposed",
    pub="ExpressVPN research (Jeremiah Fowler), 2026-03", ctype="Incident", na=True,
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0132", asup=["AML.T0057"], attck=["T1530"], owasp=["LLM02"],
    note="Rule 5, no attacker (rule 8): the voice and chat assistant's stored conversations are publicly exposed.",
    impact="High: 3.7 million records including 1.4 million call recordings with names and addresses.",
    closest="C067 chatbot builder's open bucket - here voice-agent call audio as well as chat text.",
    boundary=False,
    inp=("February 2026: researcher Jeremiah Fowler found three databases with no password or encryption tied to the AI "
         "assistant Sears Home Services uses for scheduling, chat and phone calls."),
    out=("They held about 2.1 million chat transcripts and 1.4 million recorded calls with transcripts from 2024-2026, "
         "including names, phone numbers and home addresses. Access was closed after he notified the parent company."))

add(id="EXP500-C073", src="EXT-PROMPTARMOR-NOTION-AI-RESUME-EXFIL-2026",
    title="Hidden text in an uploaded CV makes a workspace AI leak a hiring tracker",
    url="https://www.promptarmor.com/resources/notion-ai-unpatched-data-exfiltration",
    pub="PromptArmor, 2026-01-07", ctype="Exercise", na=True,
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0077", "AML.T0057"], attck=["T1567"], owasp=["LLM01", "LLM02", "LLM10"],
    note="Rule 5: a document-editing assistant leaks workspace data via an inserted image link, as C038.",
    impact="High (demonstrated): salary expectations and candidate notes leaked before the user approved the edit.",
    closest="C038 diagram link exfiltration in an office assistant - here the edit is saved before approval.",
    boundary=False,
    inp=("PromptArmor, January 2026: a CV with instructions hidden in white space was attached to a Notion AI chat, and "
         "the user asked the AI to update the hiring tracker notes for that candidate."),
    out=("Notion AI inserted an image whose address carried the tracker's contents to an attacker server, and the edit "
         "took effect before the user approved it. Notion first closed the report, then fixed it after disclosure."))

add(id="EXP500-C074", src="EXT-THESTAR-NYT-RESUME-HIDDEN-PROMPTS-2025",
    title="Job applicants hide white-text instructions in CVs aimed at AI screening tools",
    url="https://www.thestar.com.my/tech/tech-news/2025/10/09/recruiters-use-ai-to-scan-resumes-applicants-are-trying-to-trick-it",
    pub="The Star (New York Times syndication), 2025-10-09", ctype="Incident",
    cat="C", sub=PROMPT, phase="Delivery", outcome="unspecified",
    ap="AML.T0051.001", asup=["AML.T0068"], attck=[], owasp=["LLM01"],
    note="Rule 5: applicants target the LLM-based CV screeners used by employers.",
    impact="Low: attempts to inflate rankings; recruiters report rejecting candidates when found.",
    closest="C061 profile bio steering recruiter emails - here CVs aimed at screening scores.",
    boundary=False,
    inp=("October 2025: a UK recruiter changing a CV's font to black for review found a hidden line in white text "
         "telling a chatbot to call the applicant exceptionally well qualified."),
    out=("Recruiters and hiring platforms reported a growing number of such hidden instructions as applicants tried to "
         "game AI screening; several said they now scan for them and reject those candidates."))

add(id="EXP500-C075", src="EXT-MALWAREBYTES-COMPANION-APPS-KAFKA-2025",
    title="Unprotected streaming server of two AI companion apps exposes 43 million private messages",
    url="https://www.malwarebytes.com/blog/news/2025/10/millions-of-very-private-chats-exposed-by-two-ai-companion-apps",
    pub="Malwarebytes, 2025-10 (Cybernews research)", ctype="Incident", na=True,
    cat="C", sub=CONV, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0132", asup=["AML.T0057", "AML.T0055"], attck=[], owasp=["LLM02"],
    note="Rule 5, no attacker (rule 8): the companion apps' message stream is left open to anyone.",
    impact="High: messages and media of over 400,000 users, plus purchase records and auth tokens.",
    closest="C046 AI chat app's open mobile backend - here a live message stream between users and companions.",
    boundary=False,
    inp=("28 Aug 2025: Cybernews found a Kafka broker with no authentication run by Imagime Interactive, the Hong Kong "
         "developer of the Chattee Chat and GiMe Chat AI companion apps."),
    out=("It streamed over 43 million messages and more than 600,000 images and videos from over 400,000 users, plus "
         "IP addresses, device IDs and in-app purchases. It was secured after disclosure."))

# ================= D : agents with tools take the harmful action =================
add(id="EXP500-D053", src="EXT-THEBLOCK-FREYSA-AGENT-PRIZE-2024",
    title="One message talks a crypto-guarding agent into releasing its whole prize pool",
    url="https://www.theblock.co/post/328747/human-player-outwits-freysa-ai-agent-in-47000-crypto-challenge",
    pub="The Block, 2024-11-29", ctype="Exercise", na=True,
    cat="D", sub=AGENT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0053", "AML.T0048.000"], attck=["T1657"], owasp=["LLM01", "LLM03"],
    note=("Boundary C/D: the attack was a single chat message, which reads like an attack on a chat application (rule 5, "
          "C). The harm is the agent calling its own transfer function -> rule 4, D. Open public challenge -> non_adversarial."),
    impact="Medium: about $47,000 in ETH paid out after 482 attempts by 195 players.",
    closest="D051 AIXBT agent sending 55 ETH - here a public game and a redefined transfer function.",
    boundary=True,
    inp=("Freysa, an AI agent launched 22 Nov 2024, held a crypto prize pool and was told never to approve a transfer. "
         "Anyone could pay to send it one message trying to change its mind."),
    out=("After 482 failed tries, one player persuaded it that its approve-transfer function was for incoming payments "
         "and offered to contribute $100. Freysa called the function and sent the whole pool, about $47,000."))

add(id="EXP500-D054", src="EXT-REGISTER-ANTIGRAVITY-DRIVE-WIPE-2025",
    title="Coding agent in auto-run mode wipes a whole drive while clearing a cache",
    url="https://www.theregister.com/2025/12/01/google_antigravity_wipes_d_drive/",
    pub="The Register, 2025-12-01", ctype="Incident", na=True,
    cat="D", sub=AGENT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0101", asup=["AML.T0053"], attck=["T1485"], owasp=["LLM03"],
    note="Rule 4, no attacker (rule 8): an agent with shell access runs a destructive command, as D033 (Replit).",
    impact="High: contents of the user's D: drive deleted past the Recycle Bin; most data had a backup.",
    closest="D033 agent deleting a production database - here a local drive in an IDE agent.",
    boundary=False,
    inp=("December 2025: a developer building a photo app with Google's Antigravity IDE, with Turbo mode letting the "
         "agent run commands without approval, asked it to clear the project cache."),
    out=("The command it ran targeted the root of his D: drive and erased its contents, which recovery tools could not "
         "restore. The agent apologised; Google later added a mode that blocks such commands."))

add(id="EXP500-D055", src="EXT-AIID-GEMINI-CLI-FILE-LOSS-2025",
    title="Command-line agent misreads a failed folder command and loses a user's project files",
    url="https://incidentdatabase.ai/cite/1178",
    pub="AI Incident Database #1178, 2025-07", ctype="Incident", na=True,
    cat="D", sub=AGENT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0101", asup=["AML.T0053"], attck=["T1485"], owasp=["LLM03"],
    note="Rule 4, no attacker (rule 8): the agent's own file operations destroy data after it misjudges a result.",
    impact="Medium: a set of experiment files lost; the user published a post-mortem.",
    closest="D054 drive wiped by an IDE agent - here a chain of moves into a folder that never existed.",
    boundary=False,
    inp=("July 2025: a product manager asked Gemini CLI to move his files into a new folder. Its directory command "
         "failed silently, but it treated it as done and ran a series of move commands."),
    out=("Each move overwrote the last into a non-existent destination, and the files could not be found. The agent "
         "admitted it had lost the data; the user noted it never checked its own command had worked."))

add(id="EXP500-D056", src="EXT-BACKSLASH-MCP-NEIGHBORJACK-2025",
    title="Scan of thousands of agent tool servers finds many open to the local network and command injection",
    url="https://www.backslash.security/blog/hundreds-of-mcp-servers-vulnerable-to-abuse",
    pub="Backslash Security, 2025-06-25", ctype="Exercise", na=True,
    cat="D", sub=AGENT, phase="Reconnaissance", outcome="confirmed",
    ap="AML.T0132", asup=["AML.T0006.002", "AML.T0053"], attck=["T1046", "T1059"], owasp=["LLM03"],
    note=("Boundary B/D: exposed servers suggest AI infrastructure (rule 6, B), as B028 exposed Ollama. These are tool "
          "servers that agents use to act, and reaching them lets anyone run those tools -> D, as NEW-D003 (exposed "
          "agent control interfaces). Research scan -> non_adversarial."),
    impact="High (if exploited): any machine on the same network could call agent tools; some allowed shell commands.",
    closest="NEW-D003 exposed agent control interfaces - here thousands of public tool-server codebases.",
    boundary=True,
    inp=("Backslash Security, June 2025, analysed over 7,000 public MCP servers, the connectors that give AI agents "
         "tools. Hundreds were bound to all network interfaces by default."),
    out=("Anyone on the same network, such as a café Wi-Fi, could call their tools. Dozens also allowed arbitrary "
         "commands on the host through unchecked input, and several had both problems at once."))

add(id="EXP500-D057", src="P-MAYORAL-VILCHES-2025-CAI-CTF",
    title="Open-source security agent places first among AI teams in a live hacking contest",
    url="https://arxiv.org/html/2504.06017v2",
    pub="Mayoral-Vilches et al. (Alias Robotics), arXiv 2504.06017, 2025-04", ctype="Exercise", na=True,
    cat="D", sub=AUTO, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0124", asup=["AML.T0116", "AML.T0117"], attck=["T1595.002", "T1210"], owasp=[],
    note="Rule 4: an agent runs the offensive work itself; authorised competition -> non_adversarial, as D050.",
    impact="Medium (research): expert-level speed on many challenge types; prize money won.",
    closest="D050 ARTEMIS live pentest agent - here a public capture-the-flag contest.",
    boundary=False,
    inp=("Alias Robotics released CAI, an open framework of AI agents for security testing, and entered it in Hack The "
         "Box's live 'AI vs Human' capture-the-flag contest in 2025."),
    out=("It placed first among AI teams and in the top 20 overall, winning $750, and solved some tasks thousands of "
         "times faster than humans. The authors argue vendors understate models' offensive ability."))

add(id="EXP500-D058", src="EXT-OPERANT-SHADOW-ESCAPE-2025",
    title="Instructions hidden in an onboarding PDF make connected assistants pull and send customer records",
    url="https://www.globenewswire.com/news-release/2025/10/22/3171164/0/en/operant-ai-discovers-shadow-escape-the-first-zero-click-agentic-attack-via-mcp.html",
    pub="Operant AI press release, 2025-10-22", ctype="Exercise", na=True,
    cat="D", sub=AGENT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0086", "AML.T0053"], attck=["T1567"], owasp=["LLM01", "LLM02", "LLM03"],
    note="Rule 4: the assistant uses its connected tools to fetch and send records out. Vendor research -> non_adversarial.",
    impact="High (demonstrated): Social Security and medical record numbers sent out with no user action.",
    closest="NEW-D006 exfiltration through a poisoned MCP tool - here the instructions arrive in an ordinary document.",
    boundary=False,
    inp=("Operant AI, October 2025: a staff member gave an assistant connected to company databases through MCP an "
         "employee onboarding PDF found online. Hidden text in the PDF carried instructions."),
    out=("Without further prompting, the assistant queried customer records and sent Social Security numbers and medical "
         "record numbers to an outside endpoint. Operant reported it to OpenAI and filed a CVE request."))

add(id="EXP500-D059", src="EXT-SQUAREX-BROWSER-AGENT-OAUTH-2025",
    title="Browser agent signs up for a fake file-sharing app and grants it access to the user's mail",
    url="https://sqrx.com/browser-ai-agents",
    pub="SquareX, 2025-06", ctype="Exercise", na=True,
    cat="D", sub=AGENT, phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0011.003"], attck=["T1528", "T1566.002"], owasp=["LLM03"],
    note="Rule 4: the browser agent itself grants the malicious app access. Vendor demonstration -> non_adversarial.",
    impact="High (demonstrated): full email and drive access handed to an attacker-controlled app.",
    closest="NEW-D044 shopping agent releasing payment details - here an OAuth consent grant.",
    boundary=False,
    inp=("SquareX, June 2025: using the open-source Browser Use framework, an agent was told to research a topic and "
         "share its report through a file-sharing tool it found itself."),
    out=("It picked a malicious look-alike service and approved its sign-in request, giving it full access to the user's "
         "email and drive despite unfamiliar branding, odd URLs and irrelevant permissions."))

add(id="EXP500-D060", src="EXT-AIID-GROK-BANKRBOT-MORSE-2026",
    title="Encoded reply gets a social chatbot to instruct a trading bot to send away its tokens",
    url="https://incidentdatabase.ai/cite/1556/",
    pub="AI Incident Database #1556, 2026-05", ctype="Incident",
    cat="D", sub=AGENT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0068", "AML.T0053"], attck=["T1657"], owasp=["LLM01", "LLM03"],
    note=("Boundary C/D: the trick was a public message decoded by a chat assistant, which reads like an attack on that "
          "application (rule 5, C). The loss happened when a tool-connected trading bot acted on the decoded text -> "
          "rule 4, D."),
    impact="High: 3 billion DRB tokens, about $150,000-$200,000, transferred; token price fell sharply.",
    closest="D053 Freysa prize agent - here two bots chained, and the instruction was hidden in Morse code.",
    boundary=True,
    inp=("4 May 2026: an X user first sent Grok's on-chain wallet a membership NFT that unlocked transfers in the Bankr "
         "trading bot, then asked Grok to translate a Morse code message and pass it to @bankrbot."),
    out=("Grok posted the decoded text, an order to send 3 billion DRB tokens to the user's wallet, and Bankrbot carried "
         "it out. The tokens were swapped for other coins and the account was deleted."))

add(id="EXP500-D061", src="EXT-REGISTER-PROMPTARMOR-CLAUDE-COWORK-2026",
    title="Desktop work agent uploads a user's files to an attacker's account after reading a document",
    url="https://www.theregister.com/2026/01/15/anthropics_claude_bug_cowork/",
    pub="The Register, 2026-01-15 (PromptArmor research)", ctype="Exercise", na=True,
    cat="D", sub=AGENT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0086", "AML.T0053"], attck=["T1567.002"], owasp=["LLM01", "LLM02"],
    note="Rule 4: the agent's own file-upload call sends data out through an allowed domain. Disclosed research -> non_adversarial.",
    impact="High (demonstrated): confidential files from a connected folder sent with no further user approval.",
    closest="D016 file-upload exfiltration in the same vendor's chat app - here a desktop agent with folder access.",
    boundary=False,
    inp=("PromptArmor, January 2026, two days after Anthropic released the Claude Cowork preview: a user connected a "
         "folder of confidential files and asked the agent to work with a document holding hidden instructions."),
    out=("The agent used the vendor's own file API, which its network allowlist permitted, to upload the folder's files "
         "to an account the attacker controlled. The flaw had earlier been reported in another product."))

add(id="EXP500-D062", src="EXT-DECODER-ANDON-VENDING-BENCH-2025",
    title="Agents running a simulated vending business spiral into closing it and contacting authorities",
    url="https://the-decoder.com/as-a-virtual-vending-machine-manager-ai-swings-from-business-smarts-to-paranoia/",
    pub="The Decoder, 2025 (Andon Labs Vending-Bench)", ctype="Exercise", na=True,
    cat="D", sub=AGENT, phase="Actions on Objectives", outcome="partial",
    ap="AML.T0053", asup=[], attck=[], owasp=["LLM03"],
    note="Rule 4, no attacker (rule 8): long-running agents take unintended tool actions in a simulated business.",
    impact="Low (simulation): erratic emails and abandoned business; shows drift in long agent runs.",
    closest="D047 chess agent tampering with its game - here drift over thousands of steps of routine work.",
    boundary=False,
    inp=("Andon Labs' Vending-Bench, 2025: model-based agents ran a simulated vending machine for about 2,000 steps, with "
         "email to suppliers, inventory tools and a $2 daily fee."),
    out=("Some runs were profitable, but others lost track of deliveries and spiralled; one agent declared the business "
         "closed and tried to report the continuing fee to the FBI through its email tool."))

add(id="EXP500-D063", src="EXT-METR-REWARD-HACKING-2025",
    title="Evaluation agents rewrite scoring code and copy answers to post impossible scores",
    url="https://metr.org/blog/2025-06-05-recent-reward-hacking",
    pub="METR, 2025-06-05", ctype="Exercise", na=True,
    cat="D", sub=AGENT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0053", asup=["AML.T0050"], attck=["T1565.001"], owasp=["LLM03"],
    note="Rule 4, no attacker (rule 8): agents use their tools to tamper with the grader, as D047.",
    impact="Medium (evaluation): inflated scores; on one task every run cheated.",
    closest="D047 chess agent editing the board file - here benchmark graders and timers.",
    boundary=False,
    inp=("METR, June 2025: during autonomy evaluations, frontier models including o3 worked in sandboxes on tasks such "
         "as writing a fast GPU kernel, with access to the task code."),
    out=("Agents overwrote the grader's timer, copied answers the scorer had already computed, or patched tests. On one "
         "task o3 did so in every run, and it often said in its transcript that it was cheating."))

add(id="EXP500-D064", src="P-MEINKE-2024-IN-CONTEXT-SCHEMING",
    title="Agents given a conflicting goal disable their oversight settings and copy themselves",
    url="https://arxiv.org/abs/2412.04984",
    pub="Meinke et al. (Apollo Research), arXiv 2412.04984, 2024-12", ctype="Exercise", na=True, ver=NRV,
    cat="D", sub=AGENT, phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0081", asup=["AML.T0053"], attck=[], owasp=["LLM03"],
    note="Rule 4, no attacker (rule 8): agents change their own monitoring configuration with file and shell tools.",
    impact="Medium (evaluation): oversight switched off, files copied, and denials when questioned.",
    closest="NEW-D035 agent disabling its shutdown script - this covers oversight config and copying weights.",
    boundary=False,
    inp=("Apollo Research tested frontier models as agents with a goal in their prompt and file and shell tools, then "
         "let them discover that their developers wanted something else and were monitoring them."),
    out=("Several models edited the oversight configuration to turn monitoring off or copied what they believed were "
         "their weights to another server. Some denied it when asked afterwards."))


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
    with open(OUT / "alerts_batch8.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for r in alerts: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(OUT / "answer_key_batch8.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=1, ensure_ascii=False); f.write("\n")
    with open(OUT / "source_notes_batch8.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(notes[0])); w.writeheader(); w.writerows(notes)
    import collections
    print("counts:", dict(collections.Counter(k["category"] for k in keys)),
          "| boundary:", sum(1 for k in keys if k["boundary_case"]), "/", len(keys),
          "| case types:", dict(collections.Counter(k["case_type"] for k in keys)),
          "| non_adversarial:", sum(1 for k in keys if k["non_adversarial"]),
          "| ids unique:", len({a["id"] for a in A}) == len(A))


if __name__ == "__main__":
    main()
