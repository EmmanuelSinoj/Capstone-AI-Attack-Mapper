# AI Attack Mapper

RIT capstone (CSEC 490). Classifies AI-enabled attack alerts against MITRE ATT&CK, MITRE ATLAS and the OWASP LLM Top 10, and applies an automated defensive response to confirmed live prompt-injection attacks.

**Team:** Emmanuel Sinoj (orchestration and integration), Aneeq Razak (testbed and detection), Gladwin Mathews (classification and defense), Shadi Atieh (synthetic data and evaluation).
**Sponsor:** Prof. Kevser Ovaz Akpinar.

## How it works

Two paths feed one shared alert store (SQLite):

- **Live attack path** (prompt injection / jailbreak only): Garak and PyRIT attack a self-hosted testbed (Ollama); detection flags attacks on input and output; confirmed attacks are logged as alerts.
- **Synthetic alert path** (the other four taxonomy categories): 135 human-reviewed alerts drawn from MITRE ATLAS case studies and the literature.

The **Mapper** (prompt-based classifier, frozen prompt v6) assigns each alert a category, framework IDs (ATT&CK, ATLAS, OWASP LLM) and a severity. **Playbook generation** turns the result into a response. **Auto-hardening** proposes a stronger testbed system prompt and replays the frozen attack set against old and new versions. A human approves or rejects the candidate; nothing activates without approval.

## Results so far

- Held-out set (119 alerts): 95.0% category accuracy (Wilson 95% interval 89.4–97.7). ATLAS exact match 39.0%.
- Auto-hardening: orchestrated, human-gated cycle with rollback; the full pipeline run and its results are reported in the final deliverable.

## Repository layout

Everything lives in `ai-attack-mapper/`:

| Folder | What |
|---|---|
| `testbed/`, `attack_generation/` | Self-hosted target, Garak/PyRIT campaigns, replay runner |
| `detection/`, `alert_store/` | Detector and the shared `alerts.db` |
| `mapper/` | Classifier, prompt, evaluation, framework reference tables |
| `synthetic_alerts/` | Synthetic alert set and answer key |
| `playbook_generation/` | Crosswalk and response playbooks |
| `auto_hardening/`, `orchestrator/` | Hardening step and the 15-step cycle (`run_cycle.py`) |
| `evaluation/` | Accuracy and defense evaluation, test evidence (`test_evidence/TC1–TC10`) |
| `dashboard_app/` | Streamlit dashboard |
| `docs/` | `architecture.md` (developer-facing design) |

More detail: `ai-attack-mapper/README_live_attack_path.md`, `mapper/README.md`, `orchestrator/README.md`, `dashboard_app/README.md`.

## Running it

```
cd ai-attack-mapper
docker compose up -d --build          # ollama, testbed, dashboard, streamlit
python orchestrator/run_cycle.py start --base 1 --seed 46 --verify-seed 47 --dry-run
python orchestrator/run_cycle.py start --base 1 --seed 46 --verify-seed 47
python orchestrator/run_cycle.py status
python orchestrator/run_cycle.py approve --cycle <cycle-name>
python orchestrator/run_cycle.py rollback --cycle <cycle-name>
```

A full cycle takes about 4–5 hours and stops before activation. Copy `orchestrator/config.local.example.json` to `config.local.json` for local settings. The Mapper needs an Anthropic API key in the environment; the testbed and detection run free on Ollama.

The dashboard alone: `pip install -r dashboard_app/requirements.txt` then `streamlit run dashboard_app/app.py` (see `dashboard_app/README.md` for settings).

## Testing

Test cases TC1–TC10 and their sign-offs are in `ai-attack-mapper/evaluation/test_evidence/`. Unit tests: `pytest` inside the relevant folder (for example `evaluation/test_accuracy_eval.py`).
