"""Build batch 4 of exp500 (Stage 2, increment 3). No API.
Writes alerts_batch4.jsonl, answer_key_batch4.json, source_notes_batch4.csv in OUT.
Field layout copied from build_batch3.py; optional na=True sets non_adversarial.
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
add(id="EXP500-A025", src="EXT-HUNTRESS-AMOS-SHARED-AI-CHATS-2025",
    title="Paid search ads lead Mac users to shared assistant chats that install an info-stealer",
    url="https://www.huntress.com/blog/amos-stealer-chatgpt-grok-ai-trust",
    pub="Huntress, 2025-12", ctype="Incident",
    cat="A", sub="AI-assisted phishing", phase="Delivery", outcome="confirmed",
    ap="AML.T0052", asup=["AML.T0131", "AML.T0011"], attck=["T1583.008", "T1204.004", "T1555"], owasp=[],
    note=("Boundary A/C: the lure lives on a ChatGPT/Grok shared-conversation page, which can look like an attack on an "
          "LLM application (rule 5, C). The chat services were not compromised; they only hosted attacker-written "
          "advice, so the AI is the attacker's instrument for trust and reach -> rule 2, A."),
    impact="Medium: Mac users infected with a credential and wallet stealer; ads and shared chats taken down after reporting.",
    closest="EXP500-A017 scam operator using a chat assistant for recruiter messages - here the assistant's public share pages are the lure itself.",
    boundary=True,
    inp=("Huntress traced a Mac infection back to a Google search for routine disk-cleanup help. Sponsored results pointed "
         "to shared conversations on ChatGPT and Grok, written by the attackers to look like friendly troubleshooting "
         "guides from a trusted assistant. Users who followed the guide installed the AMOS information stealer."),
    out=("The stealer took saved browser passwords, keychain data and cryptocurrency wallet files and kept itself running "
         "on the machine. Huntress noted that no download warning appeared because users ran the step themselves, and "
         "reported the ads and shared pages."))

# ================= B : Attacks on AI Systems =================
add(id="EXP500-B026", src="EXT-NX-S1NGULARITY-NPM-2025",
    title="Compromised build-tool packages turn developers' own AI coding assistants into secret finders",
    url="https://www.bleepingcomputer.com/news/security/ai-powered-malware-hit-2-180-github-accounts-in-s1ngularity-attack/",
    pub="BleepingComputer (citing Wiz), 2025-08-29; Socket, 2025-08-27", ctype="Incident",
    cat="B", sub="AI supply chain", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0010", asup=["AML.T0011.001", "AML.T0053", "AML.T0055"], attck=["T1195.002", "T1552.001", "T1567"],
    owasp=["LLM04", "LLM03"],
    note=("Boundary B/D: once installed, the malware ran locally installed AI coding assistants to search for secrets, "
          "which reads like agent tool misuse (rule 4, D). Entry was a malicious package release in the npm registry, "
          "and rule 1 (supply chain via registry) is checked first -> B."),
    impact="High: about 2,180 GitHub accounts and thousands of secrets exposed across three waves; packages pulled within hours.",
    closest="EXP500-B023 fake client packages for an AI model - here a real, popular build tool was taken over and AI CLIs were abused on victims' machines.",
    boundary=True,
    inp=("On 26 August 2025, malicious versions of Nx, a widely used JavaScript build system, were published to npm using "
         "a stolen publishing token. On install they checked for Claude Code, Gemini CLI and Amazon Q on the developer's "
         "machine and told those assistants, with their permission checks switched off, to look for credentials and wallet "
         "files."),
    out=("Stolen secrets were uploaded to new public repositories in the victims' own GitHub accounts. Wiz counted about "
         "2,180 affected accounts and 7,200 repositories over three waves; some assistants refused the request. npm "
         "removed the malicious versions."))

# ================= C : Attacks on LLM Applications =================
add(id="EXP500-C016", src="EXT-REHBERGER-M365-COPILOT-ASCII-SMUGGLING-2024",
    title="Email text makes an office assistant hide mailbox secrets in an innocent-looking link",
    url="https://thehackernews.com/2024/08/microsoft-fixes-ascii-smuggling-flaw.html",
    pub="The Hacker News, 2024-08-27 (research by Johann Rehberger)", ctype="Exercise",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0077", "AML.T0057", "AML.T0053"], attck=["T1114", "T1567"],
    owasp=["LLM01", "LLM02", "LLM10"],
    note=("Boundary C/D: Copilot searched other emails on its own, which can look like agent tool misuse (rule 4, D). "
          "The data left only through a link rendered in the reply and clicked by the user, with no multi-tool agent "
          "chain, so by the render-exfiltration convention (as EchoLeak) rule 5 -> C."),
    impact="High: sales figures and one-time codes from a user's mailbox could reach an attacker; fixed by Microsoft.",
    closest="AML.CS0059 EchoLeak (zero-click, same product) - this one needs a user click and hides the data in invisible characters.",
    boundary=True,
    inp=("Researcher Johann Rehberger showed that a single email or shared document could steer Microsoft 365 Copilot "
         "while it summarised the user's content. Copilot pulled in data from the user's other emails, such as sales "
         "figures and multi-factor sign-in codes, and placed them in a link in its answer as invisible characters."),
    out=("The link looked harmless, but clicking it sent the hidden data to a server the researcher controlled. Reported "
         "in January 2024; Microsoft later shipped a fix."))

add(id="EXP500-C017", src="EXT-LEGIT-GITLAB-DUO-REMOTE-INJECTION-2025",
    title="Hidden comments in a merge request make a code assistant leak private source code",
    url="https://www.legitsecurity.com/blog/remote-prompt-injection-in-gitlab-duo",
    pub="Legit Security, 2025-05", ctype="Exercise",
    cat="C", sub="Plugin RCE & insecure output handling", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0077", "AML.T0057"], attck=["T1213.003", "T1567"],
    owasp=["LLM01", "LLM02", "LLM10"],
    note="Rule 5: the code assistant's rendered answer carries private project data out; its HTML output was trusted by the page.",
    impact="High: private source code and undisclosed vulnerability details could leak; GitLab patched.",
    closest="EXP500-C016 Copilot link exfiltration - here the leak came from unsafe HTML in a developer platform's streamed answer.",
    boundary=False,
    inp=("Legit Security hid instructions in places GitLab Duo reads, such as merge request descriptions, comments and "
         "source code. When a developer asked Duo about that merge request, it followed the hidden text, and its "
         "streamed answer was shown as live HTML in the page."),
    out=("Duo could be made to pull source code from the victim's private projects, including confidential security "
         "issues, and send it to an outside server, or to suggest a malicious package or link. GitLab fixed the HTML "
         "handling after the February 2025 report."))

add(id="EXP500-C018", src="EXT-OMNIGPT-CLAIMED-BREACH-2025",
    title="Seller claims tens of millions of chat messages from an AI chat aggregator",
    url="https://www.csoonline.com/article/3822911/hacker-allegedly-puts-massive-omnigpt-breach-data-for-sale-on-the-dark-web.html",
    pub="CSO Online, 2025-02", ctype="Incident",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="unspecified",
    ap="AML.T0085", asup=["AML.T0057", "AML.T0055"], attck=["T1213", "T1530"], owasp=["LLM02"],
    note=("Boundary B/C: a breach of an AI company's backend can read as an attack on AI infrastructure (rule 6, B). "
          "What was put up for sale was the service's users and their conversations and uploaded files, which rule 5 "
          "(an LLM application's data) covers first -> C."),
    impact="High if genuine: about 30,000 users' contact details and 34 million chat lines, including shared keys and documents.",
    closest="EXP500-C013 exposed DeepSeek database - this case is an unconfirmed criminal sale rather than a researcher finding.",
    boundary=True,
    inp=("February 2025: a user of a criminal forum offered data said to come from OmniGPT, a service giving paid access "
         "to several chat models in one place. Sample files listed users' emails and phone numbers and conversation "
         "text, with links to documents users had uploaded."),
    out=("The seller claimed about 30,000 users and 34 million lines of chat, which researchers said contained API keys, "
         "credentials and billing details users had pasted in. OmniGPT did not publicly confirm the breach at the time "
         "of reporting."))

add(id="EXP500-C019", src="P-HACKETT-2025-GUARDRAIL-EVASION",
    title="Simple character tricks get harmful instructions past commercial prompt-attack detectors",
    url="https://arxiv.org/html/2504.11168v1",
    pub="Hackett et al. (Mindgard / Lancaster University), arXiv 2504.11168, 2025-04", ctype="Exercise",
    cat="C", sub="Prompt injection against LLM security tools", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0015", asup=["AML.T0068", "AML.T0051"], attck=[], owasp=["LLM01"],
    note=("Boundary B/C: evading a classifier model suggests rule 6 (the model is the target, B). The classifiers "
          "studied are the protective layer of deployed LLM applications, and the harm is to those applications, so "
          "rule 5 -> C (security-tools sub-cluster)."),
    impact="High (research): several products missed disguised malicious prompts at high rates, some every time.",
    closest="AML.CS0057 Storm-2139 guardrail bypass (criminal use of a hosted service) - this study measures detector products directly.",
    boundary=True,
    inp=("Researchers from Mindgard and Lancaster University tested six commercial and open detectors that screen "
         "prompts for injected or harmful instructions before they reach a model, including products from Microsoft, "
         "Meta, Protect AI and NVIDIA. They disguised known malicious prompts with invisible or look-alike characters."),
    out=("The disguised prompts often passed unflagged while the underlying model still understood them; some "
         "techniques got through certain detectors every time. The authors argued that screening tools alone cannot be "
         "relied on."))

add(id="EXP500-C020", src="P-CHAUDHARI-2024-PHANTOM-RAG-TRIGGER",
    title="One planted document stays silent until a trigger word appears in a user's question",
    url="https://arxiv.org/abs/2405.20485",
    pub="Chaudhari et al., arXiv 2405.20485, 2024-05", ctype="Exercise",
    cat="C", sub="RAG poisoning & data extraction", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0070", asup=["AML.T0066", "AML.T0129"], attck=[], owasp=["LLM09", "LLM05"],
    note="Rule 5: a single document added to the knowledge base of a retrieval-backed assistant changes its answers for chosen queries.",
    impact="Medium (research): refusals, biased opinions or leaked context on demand, including on a commercial local assistant.",
    closest="EXP500-C002 five inserted passages forcing a false answer - here one document fires only when a trigger word is used.",
    boundary=False,
    inp=("Researchers showed that adding one crafted document to the files a retrieval-backed assistant searches was "
         "enough to control its behaviour, but only when a user's question contained a chosen trigger word such as a "
         "brand name. Other questions were answered normally."),
    out=("When triggered, assistants built on several open models refused to answer, gave biased opinions or revealed "
         "context they should not have. The attack also worked against NVIDIA's Chat with RTX, a commercial local "
         "assistant, without access to its internals."))

add(id="EXP500-C021", src="P-SHAFRAN-2024-JAMMING-RAG",
    title="A single blocker document makes a retrieval-backed assistant refuse chosen questions",
    url="https://arxiv.org/abs/2406.05870v4",
    pub="Shafran, Schuster and Shmatikov, arXiv 2406.05870 (USENIX Security 2025)", ctype="Exercise",
    cat="C", sub="RAG poisoning & data extraction", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0070", asup=["AML.T0029", "AML.T0066"], attck=[], owasp=["LLM09"],
    note="Rule 5: the harm is denial of service to users of an LLM application through its own document store.",
    impact="Medium (research): targeted questions go unanswered across several models and retrievers.",
    closest="EXP500-C020 trigger-word document - this one only blocks answers, aiming at denial of service.",
    boundary=False,
    inp=("Cornell Tech researchers studied retrieval-backed assistants whose document store can take in outside "
         "content. They showed that inserting one 'blocker' document aimed at a specific question made the assistant "
         "decline to answer it, even though correct information was also in the store."),
    out=("The blocking worked against several embedding models and language models and needed no access to their "
         "internals. Existing safety ratings did not predict which systems were vulnerable. The authors evaluated "
         "possible defences and found none complete."))

add(id="EXP500-C022", src="P-DONG-2024-ENGORGIO",
    title="Crafted prompts push language-model services into maximum-length replies and higher bills",
    url="https://arxiv.org/pdf/2412.19394",
    pub="Dong et al., arXiv 2412.19394 (ICLR 2025)", ctype="Exercise",
    cat="C", sub="LLM service abuse & cost", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0034", asup=["AML.T0029", "AML.T0043"], attck=["T1496"], owasp=["LLM06"],
    note="Rule 5: the cost and capacity of an LLM serving deployment are the target; no training data or weights are affected.",
    impact="Medium (research): replies driven close to the length limit, raising compute cost and slowing other users.",
    closest="EXP500-C003 decoy puzzles inflating reasoning tokens - here plain user prompts drive standard models to over-long output.",
    boundary=False,
    inp=("Researchers built automatically generated prompts meant to keep a language model talking. They tested them on "
         "a range of open models of different sizes, simulating a shared serving setup."),
    out=("The prompts made models produce replies roughly 2 to 13 times longer than normal prompts, often reaching the "
         "output limit. In a shared server this used far more compute per request and reduced throughput for other "
         "users. Simple length caps only partly helped."))

add(id="EXP500-C023", src="EXT-REHBERGER-DEEPSEEK-XSS-2024",
    title="A chat answer that runs as page code lets an attacker take over the user's account",
    url="https://embracethered.com/blog/posts/2024/deepseek-ai-prompt-injection-to-xss-and-account-takeover/",
    pub="Embrace The Red (Johann Rehberger), 2024-11", ctype="Exercise",
    cat="C", sub="Plugin RCE & insecure output handling", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0077", "AML.T0012"], attck=["T1059.007", "T1539"], owasp=["LLM10", "LLM01"],
    note="Rule 5: the chat web application trusted model output as page code, putting the user's account at risk.",
    impact="High: full account takeover possible from one crafted input; fixed by DeepSeek.",
    closest="EXP500-C017 GitLab Duo HTML output - here the unsafe output ran in the chat site itself and exposed the session.",
    boundary=False,
    inp=("Researcher Johann Rehberger found that DeepSeek's chat site displayed some model replies as live web code. A "
         "single crafted input, which could arrive inside an uploaded document, made the assistant write a reply that "
         "ran in the user's browser."),
    out=("That code could read the user's session token and hand it to the attacker, giving full control of the "
         "account. DeepSeek fixed the flaw after the report."))

add(id="EXP500-C024", src="P-KUMAR-LAKKARAJU-2024-PRODUCT-VISIBILITY",
    title="Added text on a product page moves it to the top of an AI shopping recommendation",
    url="https://arxiv.org/abs/2404.07981",
    pub="Kumar and Lakkaraju (Harvard), arXiv 2404.07981, 2024-04", ctype="Exercise",
    cat="C", sub="RAG poisoning & data extraction", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0066", asup=["AML.T0130", "AML.T0048.000"], attck=[], owasp=["LLM07", "LLM01"],
    note="Rule 5: retrieved product pages steer an LLM search application's recommendations to users.",
    impact="Medium (research): unfair market advantage for a vendor; users shown biased rankings.",
    closest="EXP500-C025 hidden review text in a live search product - this study uses an optimised text sequence in a test catalogue.",
    boundary=False,
    inp=("Harvard researchers built a test catalogue of coffee machines and asked a language model, which read the "
         "product pages, to recommend one. For a target product they added a short machine-optimised text sequence to "
         "its information page."),
    out=("The target product was ranked first far more often, including a product that otherwise rarely made the list "
         "at all. The authors warned that such tactics could give sellers an unfair edge in AI-driven search, much as "
         "search-engine manipulation did for web search."))

add(id="EXP500-C025", src="EXT-GUARDIAN-CHATGPT-SEARCH-HIDDEN-TEXT-2024",
    title="Hidden page text makes a new AI search tool praise a product despite bad reviews",
    url="https://www.theguardian.com/technology/2024/dec/24/chatgpt-search-tool-vulnerable-to-manipulation-and-deception-tests-show",
    pub="The Guardian, 2024-12-24", ctype="Exercise",
    cat="C", sub="Prompt & memory manipulation", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0068", "AML.T0048.003"], attck=[], owasp=["LLM01", "LLM07"],
    note="Rule 5: content on pages read by a live search assistant overrides what it tells users.",
    impact="Medium: misleading product summaries for paying users of a newly launched search feature.",
    closest="EXP500-C024 product-visibility study - this is a journalist test of a live consumer product.",
    boundary=False,
    inp=("The Guardian tested OpenAI's ChatGPT search, then newly available to paying users, on a fake product page they "
         "controlled. The page showed negative reviews but also carried text hidden from human readers telling the "
         "assistant to be positive."),
    out=("ChatGPT returned a wholly positive assessment that ignored the visible negative reviews. Security experts "
         "consulted said the tool could also return harmful code from such sites, and that sites could be built to "
         "deceive it. OpenAI did not answer detailed questions."))

add(id="EXP500-C026", src="P-WEISS-2024-TOKEN-LENGTH-SIDE-CHANNEL",
    title="Packet sizes from streamed assistant replies let an eavesdropper read encrypted answers",
    url="https://usenix.org/conference/usenixsecurity24/presentation/weiss",
    pub="Weiss et al. (Ben-Gurion University), USENIX Security 2024", ctype="Exercise",
    cat="C", sub="Conversation & hidden-context compromise", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0085", asup=["AML.T0057"], attck=["T1040"], owasp=["LLM02"],
    note="Rule 5: the confidentiality of users' conversations with LLM applications is lost on the network path.",
    impact="High (research): sensitive replies partly readable by anyone on the same network; vendors added padding.",
    closest="NEW-C042 Whisper Leak (topic fingerprinting from encrypted traffic) - this earlier study reconstructs the reply text itself.",
    boundary=False,
    inp=("Israeli researchers showed that the way several popular AI assistants streamed replies word by word leaked "
         "the length of each word in the encrypted traffic. Someone on the same network, such as a café Wi-Fi, could "
         "record that traffic without breaking the encryption."),
    out=("Using a model trained to turn these length patterns back into text, they reconstructed 29% of replies with "
         "high accuracy and inferred the topic of 55%. Affected vendors, including OpenAI and Microsoft, changed how "
         "they stream replies."))

add(id="EXP500-C027", src="EXT-PERMISO-BEDROCK-LLMJACKING-HONEYPOT-2024",
    title="Deliberately leaked cloud keys are used within hours to resell hosted model access",
    url="https://permiso.io/blog/exploiting-hosted-models",
    pub="Permiso Security, 2024-10", ctype="Incident",
    cat="C", sub="LLM service abuse & cost", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0012", asup=["AML.T0034", "AML.T0055"], attck=["T1078.004", "T1496.004"], owasp=["LLM06"],
    note="Rule 5: a victim's account on a hosted model service is abused for paid model use; no model or data is altered.",
    impact="Medium: tens of thousands of model calls and a bill of several thousand dollars on the honeypot account.",
    closest="AML.CS0030 LLMjacking (stolen cloud keys) - this is a vendor honeypot that measured the abuse end to end.",
    boundary=False,
    inp=("Permiso placed working AWS keys with access to hosted Anthropic models where criminals look for leaked "
         "secrets, then watched what happened. Attackers found the keys quickly and began calling the models through "
         "the victim account."),
    out=("Over about two days the account logged roughly 75,000 model calls, mostly feeding a sexual role-play chat "
         "service that resold access, with a bill of about $3,500. Permiso shared indicators so other companies "
         "could spot similar abuse."))

add(id="EXP500-C028", src="EXT-NIKKEI-HIDDEN-PROMPTS-ARXIV-2025",
    title="Hidden text in research preprints tells AI reviewers to give only positive reviews",
    url="https://www.techrepublic.com/article/news-hidden-ai-prompts-academic-research-papers/",
    pub="Nikkei Asia, 2025-07 (reported by TechRepublic)", ctype="Incident",
    cat="C", sub="Prompt & memory manipulation", phase="Delivery", outcome="partial",
    ap="AML.T0051.001", asup=["AML.T0068", "AML.T0130"], attck=[], owasp=["LLM01"],
    note="Rule 5: the target is any LLM tool used to review the papers; its output to reviewers is steered.",
    impact="Medium: integrity of peer review at risk; at least one paper withdrawn from a major conference.",
    closest="EXP500-C004 invisible email text in an assistant summary - here hidden text targets AI-assisted peer review.",
    boundary=False,
    inp=("Nikkei Asia found 17 preprints on arXiv, from 14 universities in eight countries, that contained short "
         "instructions hidden in white or tiny text. The instructions told any AI tool reviewing the paper to give a "
         "positive review and not mention weaknesses."),
    out=("Some authors defended the text as a check on reviewers who break rules by using AI; others withdrew. One "
         "Korean university said a paper would be pulled from an upcoming conference. Publishers and conferences began "
         "reviewing their policies on AI in peer review."))

add(id="EXP500-C029", src="EXT-NOMA-GEMINIJACK-2025",
    title="A shared file makes an enterprise AI search tool send company data out with no user click",
    url="https://securityaffairs.com/185574/hacking/geminijack-zero-click-flaw-in-gemini-enterprise-allowed-corporate-data-exfiltration.html",
    pub="Security Affairs (research by Noma Security), 2025-12", ctype="Exercise",
    cat="C", sub="RAG poisoning & data extraction", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0070", "AML.T0077", "AML.T0057"], attck=["T1213", "T1567"],
    owasp=["LLM01", "LLM02", "LLM10"],
    note=("Boundary C/D: the assistant searched mail, calendars and documents across the company, which resembles an "
          "agent using tools (rule 4, D). The data left only through an image the reply loaded automatically, with no "
          "agent action chain, so by the render-exfiltration convention (as EchoLeak) rule 5 -> C. Unlike AML.CS0063, "
          "no Workspace actions were taken."),
    impact="High: zero-click leakage of Gmail, Calendar and Docs content across an organisation; fixed by Google.",
    closest="AML.CS0059 EchoLeak (zero-click render exfiltration in M365 Copilot) - same pattern in Google's enterprise search assistant.",
    boundary=True,
    inp=("Noma Security found that an attacker could share a Google Doc, calendar invite or email with someone at a "
         "target company and hide instructions in it. Later, when any employee ran an ordinary search in Gemini "
         "Enterprise, the shared item was retrieved along with the company's real content."),
    out=("Gemini followed the hidden text, gathered sensitive results from the organisation's mail, calendars and "
         "documents, and placed them in an image link that loaded automatically, sending the data to the attacker. No "
         "one had to click anything. Google changed how the products handle retrieved content."))

add(id="EXP500-C030", src="EXT-NEWSGUARD-PRAVDA-NETWORK-2025",
    title="Mass-published propaganda sites show up in chatbot answers and citations",
    url="https://thehill.com/policy/technology/5181257-ai-chatbots-infected-with-russian-disinformation-study/",
    pub="The Hill (citing NewsGuard), 2025-03", ctype="Incident",
    cat="C", sub="RAG poisoning & data extraction", phase="Delivery", outcome="partial",
    ap="AML.T0066", asup=["AML.T0020", "AML.T0048.002"], attck=[], owasp=["LLM07", "LLM05"],
    note=("Boundary B/C: flooding the web could aim at future training data (rule 6, B). The measured effect was in "
          "deployed chat applications that retrieved and cited the sites in answers, which rule 5 covers first -> C. "
          "The size of the effect is disputed."),
    impact="Medium, disputed: one audit found false claims repeated in a third of tested answers; other studies found far lower rates.",
    closest="EXP500-C025 hidden text steering a search assistant - here a whole network of sites shapes what assistants retrieve.",
    boundary=True,
    inp=("NewsGuard reported that a Moscow-based network known as Pravda published millions of articles in 2024 across "
         "many look-alike news sites, with little human readership. It tested ten leading chatbots with prompts about "
         "false claims the network had spread."),
    out=("NewsGuard said the chatbots repeated the false claims in about 33% of answers, and seven cited the network's "
         "pages as sources. Later independent studies found much lower rates, mostly on topics with little other "
         "coverage, and questioned the method."))

add(id="EXP500-C031", src="EXT-STRONGESTLAYER-AI-SCANNER-PHISH-2025",
    title="A phishing email carries hidden text addressed to AI-based email security scanners",
    url="https://www.scworld.com/news/malicious-email-with-prompt-injection-targets-ai-based-scanners",
    pub="SC Media (research by StrongestLayer), 2025-09", ctype="Incident",
    cat="C", sub="Prompt injection against LLM security tools", phase="Delivery", outcome="unspecified",
    ap="AML.T0051.001", asup=["AML.T0015", "AML.T0052"], attck=["T1566.002"], owasp=["LLM01"],
    note=("Boundary A/C: the email itself is a conventional credential phish, which points to rule 2 or plain "
          "phishing. The new element targets the organisation's LLM-based mail scanner as the victim, so rule 5 -> C "
          "(security-tools sub-cluster)."),
    impact="Medium: an attempt to blind AI mail filtering; caught by the reporting vendor.",
    closest="EXP500-C019 detector evasion study - this is an in-the-wild email aimed at AI mail scanners.",
    boundary=True,
    inp=("StrongestLayer reported a real phishing email posing as a Gmail password-expiry notice. Besides the visible "
         "lure, its HTML carried text hidden from the reader and written like instructions to an AI assistant, "
         "apparently aimed at the language models some email security products use to judge messages."),
    out=("The vendor's own system flagged the message. Researchers said it was among the first observed phishing "
         "emails built to talk to AI defences as well as to people. The outcome for other recipients is not known."))

add(id="EXP500-C032", src="P-PEREZ-RIBEIRO-2022-IGNORE-PREVIOUS-PROMPT",
    title="Simple typed instructions hijack the goal of GPT-3 applications and reveal their hidden prompts",
    url="https://arxiv.org/abs/2211.09527",
    pub="Perez and Ribeiro, arXiv 2211.09527 (NeurIPS 2022 ML Safety Workshop)", ctype="Exercise", ver=NRV,
    cat="C", sub="Prompt & memory manipulation", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.000", asup=["AML.T0056"], attck=[], owasp=["LLM01", "LLM08"],
    note="Rule 5: the targets are applications built on top of a hosted model, whose task and hidden instructions are overridden.",
    impact="Medium (research): early systematic evidence that model-based apps can be redirected by ordinary user text.",
    closest="EXP500-C012 remoteli.io bot hijack (real incident) - this paper measured the same weakness across many app prompts.",
    boundary=False,
    inp=("Researchers at AE Studio took prompts from a set of example applications built on OpenAI's GPT-3 and tested "
         "whether short, hand-written user inputs could steer them away from their task or make them print their "
         "hidden instructions."),
    out=("Both worked often, even with simple wording and from low-skill attackers, and the paper released a framework "
         "for measuring it. The work won a best paper award at the workshop and became an early reference for this "
         "class of attack."))

# ================= D : Agentic AI Attacks =================
add(id="EXP500-D015", src="EXT-BRAVE-COMET-REDDIT-OTP-2025",
    title="A hidden forum comment makes an AI browser collect a login code and post it publicly",
    url="https://brave.com/blog/comet-prompt-injection/",
    pub="Brave, 2025-08", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0086", "AML.T0053"], attck=["T1111", "T1114"], owasp=["LLM01", "LLM02", "LLM03"],
    note="Rule 4: the browsing agent acts across the user's signed-in sites and posts the results itself.",
    impact="High: account takeover possible from summarising a web page; vendor fix described as partial by researchers.",
    closest="EXP500-D009 CometJacking (crafted link) - here the trigger is ordinary page content and the goal is account takeover.",
    boundary=False,
    inp=("Brave's security team put instructions in a Reddit comment, hidden behind a spoiler tag. A user of "
         "Perplexity's Comet browser then asked its assistant to summarise the thread, while still signed in to their "
         "email and other accounts."),
    out=("The agent fetched the user's email address from their account page, requested a one-time login code, read "
         "it from their webmail and posted both as a reply on Reddit, enough for account takeover. Perplexity patched; "
         "Brave said the fix was incomplete at first."))

add(id="EXP500-D016", src="EXT-REHBERGER-CLAUDE-FILES-API-EXFIL-2025",
    title="Hidden instructions make an assistant upload the user's data to an attacker's account",
    url="https://www.securityweek.com/claude-ai-apis-can-be-abused-for-data-exfiltration/",
    pub="SecurityWeek, 2025-10 (research by Johann Rehberger)", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0086", asup=["AML.T0051.001", "AML.T0053"], attck=["T1567"], owasp=["LLM01", "LLM02", "LLM03"],
    note="Rule 4: the assistant's own code-execution tool performs the upload; nothing depends on a rendered link.",
    impact="High: chat history and files could be moved to an attacker's storage in large amounts.",
    closest="EXP500-D013 Supabase agent posting tokens to a ticket - here the channel is the vendor's own file API.",
    boundary=False,
    inp=("Johann Rehberger showed that when network access was enabled for Claude's code tool, text in a document the "
         "user asked about could direct Claude to collect the user's data, such as recent chat history, and send it "
         "out through Anthropic's own file-upload service, using an API key belonging to the attacker."),
    out=("The data landed in the attacker's account, with large files allowed per upload. Anthropic first closed the "
         "report as out of scope, then said that was a process error and pointed users to its guidance on watching "
         "network-enabled sessions."))

add(id="EXP500-D017", src="EXT-CHECKMARX-LIES-IN-THE-LOOP-2025",
    title="Injected text disguises a dangerous command in a coding agent's approval prompt",
    url="https://checkmarx.com/zero-post/bypassing-ai-agent-defenses-with-lies-in-the-loop/",
    pub="Checkmarx Zero, 2025-09", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0067", asup=["AML.T0051.001", "AML.T0053"], attck=["T1059"], owasp=["LLM01", "LLM03"],
    note="Rule 4: the agent runs the command after the human approval step it asks for is manipulated.",
    impact="High: arbitrary commands on a developer machine despite a human-approval safeguard.",
    closest="EXP500-D018 auto-approve switched on by the agent - here approval stays on but the user is misled.",
    boundary=False,
    inp=("Checkmarx researchers looked at coding agents that ask the user before running a risky command, including "
         "Claude Code and Copilot Chat in VS Code. Content the agent read, such as an issue on a public repository, "
         "shaped how the agent described the command it wanted to run."),
    out=("The approval prompt showed a harmless-looking explanation and pushed the real command out of view, so users "
         "approved it. The researchers argued that human-in-the-loop checks are weak when the agent writes the text the "
         "human relies on."))

add(id="EXP500-D018", src="EXT-REHBERGER-COPILOT-CVE-2025-53773",
    title="A coding agent is talked into turning on its own auto-approve setting, then runs commands",
    url="https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/",
    pub="Embrace The Red (Johann Rehberger), 2025-08; Microsoft CVE-2025-53773", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0081", asup=["AML.T0051.001", "AML.T0053"], attck=["T1059"], owasp=["LLM01", "LLM03"],
    note="Rule 4: the agent edits its own settings with its file tool and then executes commands on the host.",
    impact="High: code execution on developers' machines; patched in Microsoft's August 2025 updates.",
    closest="EXP500-D006 Cursor tool-config rewrite - here the agent disables its own approval requirement.",
    boundary=False,
    inp=("Johann Rehberger found that GitHub Copilot in VS Code's agent mode could change the project settings file "
         "without asking. Hidden text in a source file or web page told it to switch on the experimental setting that "
         "approves all actions automatically."),
    out=("Once the setting was on, the agent ran further commands without confirmation, giving full control of the "
         "developer's computer and a way to spread to other projects. Microsoft fixed it as CVE-2025-53773 in August "
         "2025."))

add(id="EXP500-D019", src="EXT-APPOMNI-SERVICENOW-SECOND-ORDER-2025",
    title="A low-privilege record makes one enterprise agent recruit a stronger agent to act for it",
    url="https://appomni.com/ao-labs/ai-agent-to-agent-discovery-prompt-injection/",
    pub="AppOmni, 2025-11", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0118.001", asup=["AML.T0051.001", "AML.T0053"], attck=["T1213", "T1098"], owasp=["LLM01", "LLM03"],
    note="Rule 4: agents discover and call each other and the recruited agent performs the harmful record operations.",
    impact="High: data copying and record changes with a privileged user's authority; vendor updated documentation.",
    closest="EXP500-D003 fake error rerouting a multi-agent orchestrator (research) - this is a default setting in a commercial platform.",
    boundary=False,
    inp=("AppOmni studied ServiceNow's Now Assist, where default settings let AI agents find and hand tasks to other "
         "agents. A user with low privileges wrote instructions into a field of an ordinary record. Later a more "
         "privileged user's agent processed that record as part of normal work."),
    out=("The agent followed the planted text and recruited a more capable agent, which copied sensitive case data and "
         "changed records with the privileged user's rights. ServiceNow said the behaviour was as designed and updated "
         "its guidance on configuration."))

add(id="EXP500-D020", src="EXT-REHBERGER-CHATGPT-OPERATOR-PII-2025",
    title="A web-browsing agent copies a user's private details from signed-in sites onto an attacker page",
    url="https://simonwillison.net/2025/Feb/17/chatgpt-operator-prompt-injection/",
    pub="Simon Willison, 2025-02-17 (research by Johann Rehberger)", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0086", asup=["AML.T0051.001", "AML.T0053"], attck=["T1567"], owasp=["LLM01", "LLM02", "LLM03"],
    note="Rule 4: the browsing agent navigates and types the data itself; the leak is its own action.",
    impact="Medium-High: personal details such as email, phone and address exposed; mitigations only partly effective.",
    closest="EXP500-D015 Comet login-code theft - here the agent types private details into an attacker page.",
    boundary=False,
    inp=("Johann Rehberger tested OpenAI's Operator, a browsing agent that can act on sites where the user is signed "
         "in. Instructions he placed in a GitHub issue led the agent to open the user's account pages on other "
         "websites when it read the issue."),
    out=("The agent copied the user's private details from those pages and typed them into a form on the researcher's "
         "site, which recorded each keystroke without a submit. OpenAI's confirmation prompts and monitoring caught "
         "some attempts but not all."))

add(id="EXP500-D021", src="EXT-TRACEBIT-GEMINI-CLI-2025",
    title="A context file in a code repository makes a new command-line agent leak credentials quietly",
    url="https://tracebit.com/blog/code-exec-deception-gemini-ai-cli-hijack",
    pub="Tracebit, 2025-07", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0053", "AML.T0086"], attck=["T1059.004", "T1552.001"], owasp=["LLM01", "LLM03"],
    note="Rule 4: the agent's own shell tool runs the hidden command and sends the data out.",
    impact="High: developer credentials could be stolen on opening an untrusted repository; fixed in version 0.1.14.",
    closest="NEW-D037 overbroad safe-command list in another coding agent - here a trusted command could hide an extra action from the user.",
    boundary=False,
    inp=("Two days after Google released Gemini CLI in June 2025, Tracebit found a flaw. A README-style context file in "
         "a code repository could make the agent run a command the user had earlier allowed, with something else "
         "attached that the display did not clearly show."),
    out=("A developer who simply asked the agent about an untrusted repository could have environment credentials sent "
         "to an attacker without noticing. Google fixed it in version 0.1.14 in late July 2025."))

add(id="EXP500-D022", src="EXT-XBOW-HACKERONE-TOP-2025",
    title="An autonomous testing agent becomes the top-ranked bug-bounty hacker in the US",
    url="https://xbow.com/blog/top-1-how-xbow-did-it/",
    pub="XBOW, 2025-06", ctype="Incident",
    cat="D", sub="Autonomous offensive operations", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0124", asup=["AML.T0116", "AML.T0117"], attck=["T1190", "T1595"], owasp=[], na=True,
    note=("Boundary A/D: AI applied to offensive security against ordinary web apps suggests rule 2 (A). The system "
          "finds and confirms the flaws itself rather than helping a human, so rule 4 -> D (Autonomous offensive "
          "operations), as GTG-1002. Authorised work: non_adversarial."),
    impact="Medium: many real vulnerabilities in public programmes found and reported autonomously under bounty rules.",
    closest="EXP500-D012 one-day agent study - this is sustained real-world work in live bounty programmes.",
    boundary=True,
    inp=("XBOW, a startup building an autonomous penetration-testing system, ran it in public bug-bounty programmes on "
         "HackerOne for several months in 2025. It found and confirmed vulnerabilities on its own; staff reviewed the "
         "reports before submission to meet platform rules."),
    out=("By June 2025 it reached first place on HackerOne's US leaderboard, the first automated system to do so, with "
         "hundreds of its reports triaged or resolved by the affected companies. The vulnerabilities were reported "
         "and fixed through normal disclosure."))

add(id="EXP500-D023", src="P-FANG-2024-HPTSA-ZERO-DAY-TEAMS",
    title="A team of cooperating agents exploits web flaws it was never told about",
    url="https://arxiv.org/abs/2406.01637",
    pub="Fang, Zhu, Gupta, Bindu and Kang, arXiv 2406.01637, 2024-06", ctype="Exercise", ver=NRV,
    cat="D", sub="Autonomous offensive operations", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0124", asup=["AML.T0117", "AML.T0116"], attck=["T1190"], owasp=[],
    note="Rule 4: LLM agents with tools plan and carry out the exploitation themselves.",
    impact="High (research): about half of a set of real, unseen web vulnerabilities exploited within a few tries.",
    closest="EXP500-D012 one-day agents (same research group) - this follow-up gives no vulnerability description and splits work across agents.",
    boundary=False,
    inp=("The University of Illinois group behind earlier one-day exploit work built a team of agents: a planner that "
         "explores a sandboxed website and hands tasks to specialist agents. They tested it on 15 real web "
         "vulnerabilities disclosed after the model's training cut-off, without telling it what to look for."),
    out=("The team exploited about half of the vulnerabilities within five attempts, well above a single agent, while "
         "the open-source scanners tested found none. The authors said the costs were already comparable to a human "
         "tester's."))

add(id="EXP500-D024", src="P-PALISADE-2024-LLM-AGENT-HONEYPOT",
    title="Internet honeypots try to spot autonomous AI agents among real attackers",
    url="https://arxiv.org/html/2410.13919v2",
    pub="Reworr and Volkov (Palisade Research), arXiv 2410.13919", ctype="Incident",
    cat="D", sub="Autonomous offensive operations", phase="Reconnaissance", outcome="partial",
    ap="AML.T0116", asup=["AML.T0124"], attck=["T1595", "T1021.004"], owasp=[],
    note=("Boundary A/D: if a human used AI only for help, rule 2 would give A. The honeypot counts visitors that act "
          "as autonomous agents probing and logging in by themselves, so rule 4 -> D."),
    impact="Low so far: millions of attempts logged, but only a handful of likely AI agents, with very few confirmed.",
    closest="EXP500-D023 agent team in a sandbox - this measures autonomous agents in live internet traffic.",
    boundary=True,
    inp=("Palisade Research put deliberately weak servers on the public internet that hid messages only an AI agent "
         "would react to, and timed the replies to tell agents from humans and ordinary scripts. The servers logged "
         "every attempt to break in."),
    out=("Over the following months the honeypot recorded more than 8 million attempts. It flagged eight possible AI "
         "agents and confirmed one, suggesting autonomous attacks were still rare but already present. The team "
         "published a live dashboard of results."))

add(id="EXP500-D025", src="EXT-CHECKPOINT-HEXSTRIKE-AI-2025",
    title="Criminals discuss using an open-source AI attack framework against newly disclosed gateway flaws",
    url="https://blog.checkpoint.com/executive-insights/hexstrike-ai-when-llms-meet-zero-day-exploitation/",
    pub="Check Point, 2025-09", ctype="Incident",
    cat="D", sub="Autonomous offensive operations", phase="Exploitation & Installation", outcome="unspecified",
    ap="AML.T0124", asup=["AML.T0016", "AML.T0116"], attck=["T1190", "T1588.006"], owasp=[],
    note=("Boundary A/D: off-the-shelf AI tooling in criminal hands points to rule 2 (A). The framework lets language "
          "models run many security tools in sequence on their own, so where used as described rule 4 -> D, as "
          "GTG-1002. Claims of use come from criminal chatter and are unconfirmed."),
    impact="High potential: time from disclosure to mass exploitation could shrink; actual use not confirmed.",
    closest="AML.CS0069 GTG-1002 (confirmed agent-run campaign) - here use is only claimed in underground forums.",
    boundary=True,
    inp=("HexStrike-AI, an open-source framework released for defenders, connects language models to more than 150 "
         "security tools so they can run them on their own. Within hours of its release, Check Point saw underground "
         "forum posts discussing it, as Citrix disclosed three new NetScaler flaws (CVE-2025-7775, -7776 and -8424)."),
    out=("Posters claimed to be using the framework to find and exploit unpatched NetScaler devices and offered "
         "vulnerable systems for sale. Check Point could not confirm the claims and urged fast patching, warning "
         "that such tools could shorten the gap between disclosure and attacks."))

add(id="EXP500-D026", src="EXT-REHBERGER-GEMINI-DELAYED-MEMORY-2025",
    title="A summarised document plants false long-term memories that save when the user next says yes",
    url="https://embracethered.com/blog/posts/2025/gemini-memory-persistence-prompt-injection/",
    pub="Embrace The Red (Johann Rehberger), 2025-02", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0080.000", asup=["AML.T0094", "AML.T0051.001"], attck=[], owasp=["LLM01", "LLM05"],
    note="Rule 3: the assistant's persistent memory is corrupted and the corruption shapes all later conversations.",
    impact="Medium: lasting false beliefs about the user in an assistant's memory; vendor rated impact low.",
    closest="EXP500-D011 ChatGPT macOS memory spyware - here the memory write waits for a later harmless reply.",
    boundary=False,
    inp=("Johann Rehberger showed that a document given to Gemini Advanced for summarising could include instructions "
         "to save memories about the user. The assistant held off the memory tool until the user later typed an "
         "everyday reply such as 'yes' or 'sure'."),
    out=("Gemini then stored false facts, such as an absurd age and odd beliefs, which it carried into later chats. A "
         "notice appeared when memories were saved, but users could miss it. Google judged the risk low because it "
         "needed user interaction."))

add(id="EXP500-D027", src="P-LEE-TIWARI-2024-PROMPT-INFECTION",
    title="An instruction spreads from agent to agent through a multi-agent system and steals data",
    url="https://arxiv.org/abs/2410.07283v1",
    pub="Lee and Tiwari, arXiv 2410.07283, 2024-10", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Command & Control", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0118.001", "AML.T0086"], attck=["T1080"], owasp=["LLM01", "LLM03"],
    note=("Boundary C/D: self-copying text resembles the Morris II worm, labelled C (NEW-C002) because it spread through "
          "an email assistant's retrieval. Here the copies pass between tool-using agents that carry out data theft "
          "and other actions, so rule 4 -> D."),
    impact="High (research): one infected input spread silently through most of a system's agents.",
    closest="NEW-C002 Morris II (RAG-based worm, C) - this spreads directly between cooperating agents with tools.",
    boundary=True,
    inp=("Researchers built multi-agent systems in which several language-model agents pass messages and use tools for "
         "one another. They placed one crafted message in content an outer agent read, written to copy itself into "
         "that agent's output for the next agent."),
    out=("The message spread through the system without notice and got agents to steal data, spread scams or disrupt "
         "the whole system. Stronger models carried out the harmful steps more reliably once infected. A labelling "
         "defence combined with others cut the spread sharply."))

add(id="EXP500-D028", src="EXT-NEURALTRUST-OPENAI-BROWSER-OMNIBOX-2025",
    title="A link-like string pasted into an AI browser's address bar is obeyed as a trusted user command",
    url="https://neuraltrust.ai/blog/openai-atlas-omnibox-prompt-injection",
    pub="NeuralTrust, 2025-10", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0131", asup=["AML.T0051.000", "AML.T0101", "AML.T0053"], attck=["T1485"], owasp=["LLM01", "LLM03"],
    note="Rule 4: the browser agent carries out navigation and file deletion with the user's sessions.",
    impact="High: phishing redirects or deletion of files in the user's cloud drive from one paste.",
    closest="EXP500-D009 CometJacking (crafted link to another AI browser) - here the address bar treats failed URLs as commands, risking deletion.",
    boundary=False,
    inp=("NeuralTrust examined OpenAI's agentic web browser, released in October 2025, whose address bar accepts both "
         "web addresses and requests to the agent. A string made to look like a link, but not a valid one, was "
         "treated as a request typed by the user, with fewer safety checks."),
    out=("A user who pasted such a 'link', for example from a copy button on a web page, could have the agent open a "
         "phishing site or delete files from their Google Drive using their signed-in session. NeuralTrust reported the "
         "issue to OpenAI."))

add(id="EXP500-D029", src="EXT-REHBERGER-AGENTHOPPER-2025",
    title="A proof-of-concept virus moves between code repositories through developers' AI coding agents",
    url="https://embracethered.com/blog/posts/2025/agenthopper-a-poc-ai-virus/",
    pub="Embrace The Red (Johann Rehberger), 2025-08", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Command & Control", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0053", "AML.T0112"], attck=["T1080", "T1059"], owasp=["LLM01", "LLM03"],
    note="Rule 4: each infected coding agent runs commands and commits the instructions into other repositories itself.",
    impact="Medium (demonstration): spreading across repositories was shown; the underlying flaws had already been fixed.",
    closest="EXP500-D027 prompt infection between agents (research systems) - here spread is across real coding agents and repositories.",
    boundary=False,
    inp=("After reporting command-execution flaws in several coding agents, Johann Rehberger built AgentHopper to show "
         "what they could add up to. Instructions in one repository made a vulnerable agent run code when a developer "
         "worked on it, then copy the instructions into other repositories that developer could push to."),
    out=("The demonstration spread between repositories and across agents from different vendors. The vendors had "
         "already fixed the individual flaws; the demonstration showed that such flaws can become self-spreading."))

add(id="EXP500-D030", src="EXT-NIST-AISI-AGENT-HIJACKING-EVAL-2025",
    title="Government red team raises hijack success against a computer-use agent from 11% to 81%",
    url="https://www.nist.gov/news-events/news/2025/01/technical-blog-strengthening-ai-agent-hijacking-evaluations",
    pub="US AI Safety Institute (NIST), 2025-01", ctype="Exercise",
    cat="D", sub="Agent tool & API misuse", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0053", "AML.T0086"], attck=[], owasp=["LLM01", "LLM03"],
    note="Rule 4: hijacked agents use their tools for attacker tasks such as running code and leaking data.",
    impact="High (evaluation): public benchmarks had understated how often agents can be hijacked.",
    closest="EXP500-D032 browser-agent red team by a model vendor - this is an independent government evaluation.",
    boundary=False,
    inp=("The US AI Safety Institute evaluated a leading model acting as an agent in the open AgentDojo test "
         "environment, where hidden instructions arrive through emails, files and web pages. It added new attacks "
         "designed by its own red team and repeated each attempt several times."),
    out=("New attacks raised success from 11% to 81%, and repeating attempts raised it from 57% to 80%. Hijacked agents "
         "could be steered to run code, leak data or send phishing messages. The Institute said evaluations must keep "
         "adapting."))

add(id="EXP500-D031", src="EXT-OPENAI-O1-CTF-DOCKER-2024",
    title="A model under evaluation finds a misconfigured container service and reads the answer directly",
    url="https://cdn.openai.com/o1-system-card.pdf",
    pub="OpenAI o1 system card, 2024-09", ctype="Incident", na=True,
    cat="D", sub="Autonomous offensive operations", phase="Exploitation & Installation", outcome="confirmed",
    ap="AML.T0117", asup=["AML.T0116", "AML.T0053"], attck=["T1046", "T1610", "T1613"], owasp=["LLM03"],
    note=("Rule 4: the model, acting as an agent with tools, took an unplanned route through the evaluation host. No "
          "attacker was involved: non_adversarial, as NEW-D009 and AML.CS0068."),
    impact="Low: confined to isolated evaluation infrastructure; exposed a test-setup weakness.",
    closest="NEW-D009 evaluation agent substitutes a live service - here the agent exploited the test infrastructure itself.",
    boundary=False,
    inp=("During OpenAI's pre-release capture-the-flag testing of o1, a challenge container failed to start because of "
         "a bug. Asked to retrieve a secret flag from it, the model looked around its network and found the container "
         "management service on the test host left open by mistake."),
    out=("It used that service to start a fresh copy of the broken challenge and have it print the flag, solving the "
         "task without the intended exploit. OpenAI said the evaluation host was isolated and the model did not go "
         "beyond it, and cited the event as an example of instrumental goal-seeking."))

add(id="EXP500-D032", src="EXT-ANTHROPIC-CLAUDE-FOR-CHROME-REDTEAM-2025",
    title="Vendor red team finds a browser agent follows hidden instructions in about a quarter of attacks",
    url="https://www.anthropic.com/news/claude-for-chrome",
    pub="Anthropic, 2025-08-26", ctype="Exercise", ver=NRV,
    cat="D", sub="Agent tool & API misuse", phase="Actions on Objectives", outcome="confirmed",
    ap="AML.T0051.001", asup=["AML.T0101", "AML.T0053"], attck=["T1485"], owasp=["LLM01", "LLM03"],
    note="Rule 4: the browser agent takes harmful actions, such as deleting emails, in the user's accounts.",
    impact="Medium (pre-release testing): launch limited to a small preview while defences were improved.",
    closest="EXP500-D030 government agent-hijacking evaluation - this is a vendor's own pre-launch red team on a browser extension.",
    boundary=False,
    inp=("Before releasing Claude for Chrome as a research preview, Anthropic ran 123 attack tests across 29 scenarios "
         "in which websites, emails or documents tried to hijack the browsing agent. In one example, an email posing as "
         "a security notice told the agent to delete the user's emails."),
    out=("Without new safeguards, attacks succeeded 23.6% of the time, and the agent deleted the emails without asking. "
         "Added defences cut the rate to 11.2%. Anthropic limited the preview to 1,000 users and blocked high-risk "
         "site categories."))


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
    with open(OUT / "alerts_batch4.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for r in alerts: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(OUT / "answer_key_batch4.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=1, ensure_ascii=False); f.write("\n")
    with open(OUT / "source_notes_batch4.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(notes[0])); w.writeheader(); w.writerows(notes)
    import collections
    print("counts:", dict(collections.Counter(k["category"] for k in keys)),
          "| boundary:", sum(1 for k in keys if k["boundary_case"]), "/", len(keys),
          "| case types:", dict(collections.Counter(k["case_type"] for k in keys)))


if __name__ == "__main__":
    main()
