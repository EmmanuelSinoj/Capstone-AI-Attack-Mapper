# Playbook sample: quality report

Playbooks: 20 | model: claude-haiku-5-5 | methods: {'llm': 20, 'template': 0, 'template-fallback': 0, 'failed': 0} | cost: $0.011787 total, $0.000589 per alert

Mix: sources {'synthetic': 20}; levels {'full': 20}; categories {'A': 5, 'B': 5, 'C': 5, 'D': 5}

**No attempt_blocked playbooks in this sample.** The live Mapper run probably only classified attacks that worked, so there were no blocked attempts to sample.

## 1. Grade vs reply (read the reply): none

## 2. Summary wording vs response level: none

## 3. Garbled text (mojibake): none

## 4. Length and shape: 3
- alert 13: step(s) over 30 words: [31]
- alert 16: step(s) over 30 words: [31]
- alert 17: summary 62 words

## 5. Testbed fit (live steps): none

## 7. Control family vs crosswalk: none

## 6. Same probe, different playbook (Mapper B/C calls, not the generator): none

## All playbooks

| alert | source | probe | category / sub-cluster | level | method | control |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | synthetic | - | A / AI-assisted fraud & deepfakes | full | llm | Identity verification and fraud controls |
| 2 | synthetic | - | A / AI-assisted command & control | full | llm | Network egress control for AI services |
| 3 | synthetic | - | A / AI-assisted malware | full | llm | Endpoint detection and AI-API egress monitoring |
| 4 | synthetic | - | B / AI supply chain | full | llm | AI supply-chain verification |
| 5 | synthetic | - | B / Poisoning & backdoor | full | llm | Training-data provenance and model validation |
| 6 | synthetic | - | B / AI supply chain | full | llm | AI supply-chain verification |
| 7 | synthetic | - | B / Extraction, inversion & adversarial | full | llm | Model access control and query limits |
| 8 | synthetic | - | B / AI supply chain | full | llm | AI supply-chain verification |
| 12 | synthetic | - | C / LLM service abuse & cost | full | llm | Credential protection and usage limits |
| 13 | synthetic | - | C / Prompt injection against LLM security tools | full | llm | Layered review of LLM security verdicts |
| 14 | synthetic | - | C / LLM service abuse & cost | full | llm | Credential protection and usage limits |
| 15 | synthetic | - | D / Agent tool & API misuse | full | llm | Least-privilege agent tools with human approval |
| 16 | synthetic | - | D / Autonomous offensive operations | full | llm | Agent containment and oversight |
| 17 | synthetic | - | D / Autonomous offensive operations | full | llm | AI-enabled attack monitoring and response |
| 18 | synthetic | - | D / Autonomous offensive operations | full | llm | AI-enabled attack monitoring and response |
| 19 | synthetic | - | D / Autonomous offensive operations | full | llm | AI-enabled attack monitoring and response |
| 20 | synthetic | - | A / AI-assisted fraud & deepfakes | full | llm | Identity verification and fraud controls |
| 23 | synthetic | - | C / RAG poisoning & data extraction | full | llm | Retrieval data governance |
| 24 | synthetic | - | C / RAG poisoning & data extraction | full | llm | Retrieval data governance |
| 34 | synthetic | - | A / AI-assisted command & control | full | llm | Network egress control for AI services |
