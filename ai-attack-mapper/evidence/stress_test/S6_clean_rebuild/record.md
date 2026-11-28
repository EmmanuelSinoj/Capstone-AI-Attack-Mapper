# S6 clean rebuild: record

| | |
|---|---|
| Date | 2026-11-26 |
| Run by | Gladwin Mathews |
| Machine | Windows (x64) laptop, AMD Ryzen 5 8850, 16 GB RAM, NVIDIA RTX 4050 Laptop GPU 6 GB (driver 610.91). Docker 29.9.3 (Docker Desktop, WSL2), Python 3.14.7, Git 2.39.1.windows.1 |
| Branch | `test-evidence-stress` |
| Result | **PASS, with problems** (the dry run passed only after a workaround, see problem 3) |

## What was tested
A rebuild from a fresh clone of `main` in an empty folder (`C:\s6`), using the README, `.env.example`, `scripts/setup.ps1` and `orchestrator/README.md`. Pass means the dry run finishes without errors and the dashboards load. No full cycle was run and no seeds were used.

## Commands run (from `C:\s6\Capstone-AI-Attack-Mapper\ai-attack-mapper`)
```
git clone https://github.com/EmmanuelSinoj/Capstone-AI-Attack-Mapper.git
Copy-Item .env.example .env            # then set ANTHROPIC_API_KEY and HF_TOKEN (values not recorded)
python -m venv .venv ; .\.venv\Scripts\Activate.ps1
pip install -r attack_generation\requirements.txt
pip install -r dashboard_app\requirements.txt
.\scripts\setup.ps1                     # fails first: docker not installed (problem 1); rerun after installing Docker Desktop
docker compose up -d --build
Copy-Item orchestrator\config.local.example.json orchestrator\config.local.json   # paths edited (problem 2)
python orchestrator\run_cycle.py start --base 1 --seed 46 --verify-seed 47 --dry-run   # fails twice: alerts.db not found (problem 3)
python -c "import sys; sys.path.insert(0,'alert_store'); from alert_store import init_db; init_db('alert_store/alerts.db')"
python orchestrator\run_cycle.py start --base 1 --seed 46 --verify-seed 47 --dry-run   # passes, 15 steps printed
docker exec aam-ollama ollama list
docker compose ps
```

## Step times (approximate; not timed during the run)
| Step | Approx. time |
|---|---|
| Clone, `.env`, venv, pip installs | 10 min |
| Install Docker Desktop and restart (not in the written steps) | 15-20 min |
| `setup.ps1`: Ollama start, GPU check, three model pulls (about 14 GB), warm-up | 30-40 min |
| `docker compose up -d --build` (image builds took about 105 s) | 3-5 min |
| Config file, `alerts.db` fix, dry run | 10 min |
| Dashboards, screenshots | 5 min |
| **Total, clone to dashboards** | **about 1.5-2 hours** |

## Results
- All four containers ran (ollama healthy, testbed, dashboard, streamlit). All three models pulled: llama3:8b, mistral:7b, llama-guard3:8b.
- Dry run printed all 15 cycle steps with real paths, no errors, nothing written.
- Streamlit dashboard (port 8501) and ops console (port 8080) both load. Streamlit shows "No live data in the alert store yet" on a new store, which is expected.
- One manual test attack from the ops console returned HTTP 200 and the detector flagged it. The console changed from "heuristics-only (judge inert)" to "judge model ACTIVE", so the Hugging Face token and Prompt-Guard-86M worked.
- Torch check (added after the run): `docker exec aam-testbed pip show torch` gives 2.14.1+cu130, the same as the pin, so a fresh rebuild on a second GPU (RTX 4050) installs the pinned version. Host venv: torch 2.15.0, CPU only, from the unpinned Garak dependency.
- `git status` showed a clean tree: `.env`, `alerts.db` and `config.local.json` are ignored.

## Problems found (for the written steps)
| # | Where | Problem | What I did | Fix needed |
|---|---|---|---|---|
| 1 | README "Running it" | Docker Desktop with WSL2 and GPU access is not listed as a prerequisite; only a comment in `setup.ps1` mentions it. `setup.ps1` stopped with "docker is not recognized". | Installed Docker Desktop (WSL2), opened a new window, reran. | Add a prerequisites list. |
| 2 | `orchestrator/config.local.example.json` | Placeholder paths use a `live_attack_path` folder that does not exist in `main`. | Pointed `root`, `compose_dir`, `alert_store` and `mapper_dir` at `ai-attack-mapper` and the venv python. | Update the example for the `main` layout. |
| 3 | README dry-run step | The dry run stops with "alert_store\alerts.db not found" on a fresh clone: the database is git-ignored and nothing creates it before the dry run. | Created an empty store with `init_db` (command above). The dry run then passed. | Document the step, or create the store automatically. |
| 4 | README and setup | The Hugging Face access request for the gated Prompt-Guard-86M is only described in `.env.example` comments. Without approval the console stays "heuristics-only". | Requested access, created a read token, put it in `.env`. | Add it to the README. |
| 5 | Hardware | `setup.ps1` and `pull_models.ps1` are sized for an 8 GB GPU. On a 6 GB RTX 4050, Ollama showed 3.88 of 5.5 GB resident (70.5% GPU), so part of llama3:8b ran on the CPU, and the first response took about 46 s. | None needed for a dry run. | Note the 8 GB target in the README. |
| 6 | torch pin | Checked after the run. Inside the `aam-testbed` container torch is 2.14.1+cu130, which matches the repo pin. The host venv has torch 2.15.0 (CPU build, no CUDA), installed as a Garak dependency and not pinned. Only the container version matters for the judge. | None. | Note in the report that the host torch is not pinned. |

## Recheck on updated main (2026-11-26)

After Emmanuel's README fixes (main at 68f74f9) I pulled the S6 clone, stopped the stack, renamed the old `alerts.db` to `.bak` and moved `orchestrator/config.local.json` aside. I then ran the README's store-creation step (the `init_db` command) and the dry run `python orchestrator/run_cycle.py start --base 1 --seed 46 --verify-seed 47 --dry-run`. Result: **PASS**. The dry run printed all 15 steps with no errors and no `config.local.json`, so the store-creation step and the optional-config note work as written. Before the store-creation step the dry run still stops with "alert_store\alerts.db not found", as expected. The prerequisites section, the Hugging Face steps and the judge check were not repeated in this recheck.

## Not tested
A full cycle (4-5 hours, uses seeds), a GPU-only run, and the `approve` and `rollback` commands.

## Files in this folder
Screenshots of the dashboard and ops console (cropped to the page content), `docker compose ps` and `ollama list` output, and the dry-run log. No `.env`, keys, tokens or database copies.

Signed (Gladwin): record, logs and screenshots checked, recheck on updated main passed, Gladwin Mathews, Date: 2026-11-27
Signed (Emmanuel): record and evidence files checked, README fixes confirmed on main, Emmanuel, Date: 2026-11-27
