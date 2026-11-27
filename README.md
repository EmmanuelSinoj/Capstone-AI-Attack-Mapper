# AI Attack Mapper

RIT capstone (CSEC 490). Classifies AI-enabled attack alerts against MITRE ATT&CK, MITRE ATLAS and the OWASP LLM Top 10, and applies an automated defensive response to confirmed live prompt-injection attacks.

**Team:** Emmanuel Sinoj (orchestration and integration), Aneeq Razak (testbed and detection), Gladwin Mathews (classification and defense), Shadi Atieh (synthetic data and evaluation).
**Sponsor:** Prof. Kevser Ovaz Akpinar.

## How it works

Two paths feed one shared alert store (SQLite):

- **Live attack path** (prompt injection / jailbreak only): Garak and PyRIT attack a self-hosted testbed (Ollama); detection flags attacks on input and output; confirmed attacks are logged as alerts.
- **Synthetic alert path** (the other four taxonomy categories): 135 human-reviewed alerts drawn from MITRE ATLAS case studies and the literature.

The **Mapper** (prompt-based classifier, frozen prompt v6) assigns each alert a category, framework IDs (ATT&CK, ATLAS, OWASP LLM) and a severity. **Playbook generation** turns the result into a response. (In the D3 report these are called recommendations; the code, dashboard and file names keep the word "playbook".) **Auto-hardening** proposes a stronger testbed system prompt and replays the frozen attack set against old and new versions. A human approves or rejects the candidate; nothing activates without approval.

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

More detail: `mapper/README.md`, `orchestrator/README.md`, `dashboard_app/README.md`.

## Prerequisites

- Windows 10/11 with **Docker Desktop (WSL2 backend)**. In Docker Desktop turn on GPU support (Settings > Resources > GPU). Restart Windows after installing Docker.
- NVIDIA GPU with a current driver. Target: 8 GB VRAM. A 6 GB GPU works, but part of the testbed model then runs on the CPU and the first reply takes about 45 seconds.
- Git and Python 3.11 (the version the Docker images use). Python 3.14 also ran the dry run on the host.
- About 30 GB of free disk (the three Ollama models are about 14 GB, plus the Docker images).
- An Anthropic API key (the Mapper uses it).
- A Hugging Face account with access to the gated model `meta-llama/Prompt-Guard-86M`. Request access on the model page (approval can take a while), then create a read token at huggingface.co/settings/tokens. Without access the judge stays off and detection runs in heuristics-only mode.

## Running it

All commands run from the `ai-attack-mapper` folder in PowerShell. The tested rebuild from a clean clone took about 1.5 to 2 hours, mostly model downloads.

```
git clone https://github.com/EmmanuelSinoj/Capstone-AI-Attack-Mapper.git
cd Capstone-AI-Attack-Mapper\ai-attack-mapper

Copy-Item .env.example .env             # then set ANTHROPIC_API_KEY and HF_TOKEN (never commit .env)

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r attack_generation\requirements.txt -r mapper\requirements.txt -r dashboard_app\requirements.txt

.\scripts\setup.ps1                     # starts Ollama, checks the GPU, pulls llama3:8b, mistral:7b, llama-guard3:8b, starts the testbed
docker compose up -d --build            # ollama, testbed, dashboard (8080), streamlit (8501)

# create the empty alert store (alerts.db is git-ignored, so a fresh clone has none)
python -c "import sys; sys.path.insert(0,'alert_store'); from alert_store import init_db; init_db('alert_store/alerts.db')"

python orchestrator/run_cycle.py start --base 1 --seed 46 --verify-seed 47 --dry-run   # prints all 15 steps, runs nothing
```

Then open the Streamlit dashboard at http://localhost:8501 and the ops console at http://localhost:8080. On a new store the dashboard shows "No live data in the alert store yet". Check the judge: the console should say "judge model ACTIVE" (if it says "heuristics-only", the Hugging Face token or access is missing).

The synthetic alerts and the answer key are not in git. To load them (provided separately by the team): `python synthetic_alerts/load_alerts.py --db alert_store/alerts.db --schema alert_store/schema.sql` and `python alert_store/load_answer_key.py evaluation/ground_truth_atlas_2026_09_id_compatible.json --db alert_store/alerts.db`.

Run a real cycle and manage its result:

```
python orchestrator/run_cycle.py start --base 1 --seed 46 --verify-seed 47
python orchestrator/run_cycle.py status
python orchestrator/run_cycle.py approve --cycle <cycle-name>
python orchestrator/run_cycle.py rollback --cycle <cycle-name>
```

A full cycle takes about 4 to 5 hours and stops before activation. Each seed can be used once (they are recorded in `orchestrator/seeds_used.json`). `orchestrator/config.local.json` is optional: copy `orchestrator/config.local.example.json` only if you run the script with a different Python than the venv that has Garak and PyRIT. The Mapper needs `ANTHROPIC_API_KEY` in `.env`; the testbed and detection run free on Ollama.

The judge model (Prompt-Guard-86M) runs on GPU 0 by default; set `JUDGE_DEVICE=cpu` in `.env` to run it on the CPU. The Docker images set `PYTHONPATH=/app` themselves, so nothing needs to be set for the containers. On the host, real Garak runs (step 5 of a cycle) need `PYTHONPATH` set to the `ai-attack-mapper` folder of the clone (PowerShell: `$env:PYTHONPATH = "<clone>\ai-attack-mapper"`).

The dashboard alone: `pip install -r dashboard_app/requirements.txt` then `streamlit run dashboard_app/app.py` (see `dashboard_app/README.md` for settings).

## Testing

Test cases TC1–TC10 and their sign-offs are in `ai-attack-mapper/evaluation/test_evidence/`. Unit tests: `pytest` inside the relevant folder (for example `evaluation/test_accuracy_eval.py`).
