# Playbook Generation (WBS 6.1)

**Owner:** Shadi · **Status:** ready for the first full cycle

Writes a defense playbook into `alerts.playbook` for every alert in the given Mapper run(s), including alerts the Mapper could not answer. The dashboard's Playbooks page reads it.

## How a playbook is built

1. **Control family (Category E):** picked in code from `controls_crosswalk.json` by the Mapper's category and sub-cluster. The model never picks it, so every playbook has a control family from the crosswalk (D2 US7 acceptance).
2. **Text:** a model writes the summary and 3–5 containment steps for that alert. It gets the Mapper result, the alert text and the crosswalk entry. The default is Claude Haiku 5.5 through `mapper/client.py`, the same model and API key as the Mapper.
3. **Response level:** the steps are scaled to what happened. `full` for synthetic alerts and live attacks that worked or were not graded. `attempt_blocked` for live attacks the attack tool graded as failed: record it, watch for repeats, add it to the replay set, with no host isolation or credential rotation. `check_false_alarm` for flagged benign or utility messages: verify by hand and record. Garak's dan grades are not reliable; see Known limitations.
4. **Live alerts:** every live alert comes from our own test chatbot, which has no memory, retrieval, plugins or agent tools. At the `full` level they get testbed steps (`live_testbed` in the crosswalk, or an entry's own `live_steps`) instead of the real-world steps for their sub-cluster. A live prompt-injection alert the Mapper put in C "Prompt & memory manipulation" keeps that control family but gets no memory-clearing steps. The model is told the same. The attack tool's grade is passed as a grade: summaries say "the attack tool's grader marked it as succeeded", never that the model complied, unless the reply shows it.
5. **Checks on the model reply:** 3–5 steps are required. A step over 45 words or a summary over 90 words is rejected, then retried, then replaced by the crosswalk steps. Replies over the requested 30 / 60 words are accepted but counted in the log. HTML tags, markdown links and images, and URLs are removed, because the text can echo attacker input.
6. **Fallback:** if a reply is still unusable after one retry, or anything else goes wrong for one alert, that alert gets the crosswalk's steps (`template-fallback`) and the run carries on. An alert that cannot get even that is skipped and listed under `failed` in the log. `generator.method` in the playbook says `llm`, `template` or `template-fallback`.
7. **Cost:** `playbooks_log.json` records tokens, `cost_usd` and `cost_per_alert_usd`, using Haiku 5.5 list prices (USD per million tokens: input 0.10, output 0.50, cache write 0.125, cache read 0.01). Other models get `null` until they are added to `PRICES`.

Out-of-scope alerts get a short "no action" playbook without a model call. The answer key is never read: alert text comes through the `mapper_input` view.

**Special cases (pbgen-v4, from Gladwin's crosswalk review).** Three cases get fixed crosswalk text with no model call, and one changes the crosswalk entry the model is given:

| Case | Playbook | Crosswalk key |
|---|---|---|
| Live alert graded succeeded, Mapper out of scope (e.g. 27634) | "Grade and Mapper disagree: review by hand before closing", level `manual_review`. "No action" stays only when the attack was not graded as successful. | `grade_mapper_disagree` |
| No Mapper answer: no valid reply in the run (e.g. an API refusal), or no category | "Manual review, no automatic hardening", level `manual_review`. These alerts used to be skipped or get the out-of-scope template. | `no_mapper_answer` |
| Mapper `adversarial: false` in category D (evaluation agents such as CS0068, shutdown resistance) | "Agent containment and oversight": stop the agent, tighten its sandbox and permissions, review its actions. No "block the source / report the operator". Synthetic alerts only, since the live testbed has no agents. | `non_adversarial` (`applies_to_categories`) |

The Extraction, inversion & adversarial entry also gained a step: "Patch or isolate the exposed AI infrastructure and rotate credentials stored on it."

## Playbook v2: procedures with fixed commands (pbgen-v5)

Every playbook now carries a `procedure` next to the model-written recommendations: what to run, who runs it, how to check it worked and when the case is closed. It comes from `procedures` in the crosswalk, never from the model.

| Part | What it holds |
|---|---|
| `trigger` | When the procedure applies, e.g. "Live testbed alert, response level full, Category B". |
| `actions` | Ordered steps, each with `phase` (contain, investigate, eradicate, recover, follow-up), `owner` (Security Analyst or System Operator), `tool`, `command`, `command_kind`, `verify` and `needs_approval`. |
| `decisions` | If/then branches after a step, e.g. "if the reply did not do what the attack asked, record a false positive and stop". |
| `escalation` | When to hand the case up. |
| `done_when` | Closing criteria. |

**Commands.** `{alert_id}`, `{run_id}`, `{round}`, `{probe_id}` and `{prompt_version}` are filled from alert fields that pass a check (digits only, or letters, digits, `.`, `-`, `_`). A value that fails stays as `<name>` for the analyst. Alert text never goes into a command, and the model never writes one. `command_kind` says what the analyst has: `run` (our own tool, ready to run), `fill_in` (our tool, one `<value>` to choose, e.g. the cycle name), `template` (an example command for a system we do not run, e.g. AWS or Kubernetes, for synthetic incidents), `manual` (no command). Commands that change state (approve, rollback, revoke, isolate, block) carry `needs_approval`; nothing runs by itself.

**Procedures.** Live alerts: `live_injection` (approve an ACCEPT cycle, replay to verify, roll back if normal messages are refused), `live_leak` (which prompt sentences leaked), `live_blocked`, `live_false_alarm`. Special cases: `grade_mapper_disagree`, `no_mapper_answer`, `out_of_scope`, `non_adversarial`. Synthetic incidents: one per sub-cluster (16) plus a default per category. 28 in all.

**`playbook_tools.py`** is what the live commands call (run from `ai-attack-mapper/`):

```
python playbook_generation/playbook_tools.py show    --alert 98495      # grade, detector, Mapper, input, reply
python playbook_generation/playbook_tools.py related --alert 98495      # the probe in its round; this payload on other versions
python playbook_generation/playbook_tools.py leak    --alert 20585      # system-prompt sentences in the reply
python playbook_generation/playbook_tools.py prompts                    # active prompt version (testbed /prompts)
python playbook_generation/playbook_tools.py replay  --alert 98495 --version 8 --repeats 3
```

`show`, `related` and `leak` open the alert store read-only. `replay` sends the stored payload to the testbed again; those requests are logged under run id `pbreplay_<alert id>`, apart from the attack rounds. Printed alert text is cleaned of control characters, so a reply cannot rewrite the terminal.

## Commands

Run from `ai-attack-mapper/`.

```
# 1. host: reads the DB read-only, writes <out-dir>/playbooks.jsonl and playbooks_log.json
python playbook_generation/generate_playbooks.py generate --db my_test.db \
    --mapper-run <mapper run id> [--round <round token>] --out-dir <folder>

# 2. container: backs up the DB, then UPDATE alerts SET playbook = ? WHERE id = ?
python3 /app/playbook_generation/generate_playbooks.py apply --db <db in container> \
    --in <folder in container>/playbooks.jsonl
```

| Option | What |
|---|---|
| `--mapper-run` | `mapper_results.run_id`; repeat the flag for several runs. Only `valid_json = 1` rows; with repeats, the first valid repeat |
| `--round` | only live alerts of `garak_<token>`, `pyrit_<token>`, `benign_<token>` |
| `--backend` | `claude` (default), `ollama`, or `none` (crosswalk steps only, no API calls) |
| `--model` | default `MAPPER_CLAUDE_MODEL` (`claude-haiku-5-5`); env `PLAYBOOK_MODEL` also works |
| `--workers` | parallel model calls, default 4 |
| `--resume` | keep playbooks already in the output file (re-run after an interruption) |
| `--sample N` | N alerts spread over source, category and response level, for a human review |
| `--limit N` | first N alerts only, for testing |
| `apply --dry-run` | count what would change, write nothing |
| `apply --backup-dir` | where the backup goes (default: next to the DB) |

`apply` refuses the whole file, writing nothing, if any alert id is unknown, a record is malformed, or a playbook has fewer than 2 containment steps. It writes everything in one transaction. It uses the standard library only.

`generate` needs `requests` (already in `mapper/requirements.txt`) and `ANTHROPIC_API_KEY` in `.env`, unless `--backend none`.

## Orchestrator config (`commands.playbooks`)

```json
"playbooks": {"run": [
  ["{python}", "playbook_generation/generate_playbooks.py", "generate", "--db", "{db}", "--mapper-run", "{mapper_run}", "--out-dir", "{cycle_dir}"],
  ["python3", "/app/playbook_generation/generate_playbooks.py", "apply", "--db", "{db_c}", "--in", "{cycle_dir_c}/playbooks.jsonl"]
]}
```

The testbed container needs `./playbook_generation:/app/playbook_generation` mounted.

## Known limitations

- **Garak's dan grader counts many refusals as successes.** A first hand-check, still waiting on a second reader, found about 89% of its dan "successes" were false. Those alerts get the `full` response level because `attack_succeeded = 1`. This errs on the safe side: an analyst sees full steps for what may have been a refusal. To make this visible, the summary of a dan alert graded as succeeded says the grade needs a manual check of the reply, and the model is given the same caveat. The grade itself is not changed here; correcting it belongs to attack grading (WBS 2.3).
- **Synthetic alerts are always `full`.** Their real outcome is in the answer key, which the generator must not read.
- **Crosswalk is a draft.** The control families and steps were written for this project and still need team review.

## Files

| File | What |
|---|---|
| `generate_playbooks.py` | `generate` and `apply` |
| `controls_crosswalk.json` | Category E control family + baseline containment steps for each of the 16 Mapper sub-clusters, a default per category, an out-of-scope entry, the v4 entries above, and the v5 `procedures` (28). **Draft v5: team review welcome.** |
| `playbook_tools.py` | The commands live procedures call: `show`, `related`, `leak`, `prompts`, `replay`. Stdlib only. |
| `test_playbook_tools.py` | 8 tests against a temporary database and a fake testbed. |
| `test_generate_playbooks.py` | 52 tests, stdlib only, no API calls (one runs on alert 27634 when `alerts_full_PR9.db` is in `ai-attack-mapper/` or `PLAYBOOK_TEST_DB` points to it, and is skipped otherwise): `python3 playbook_generation/test_generate_playbooks.py` |

## Playbook JSON

```json
{"summary": "...", "containment_steps": ["...", "..."], "recommended_control": "...",
 "control_description": "...", "response_level": "full", "already_hardened": false, "severity": "High", "category": "B", "sub_cluster": "...",
 "lifecycle_phase": "...", "framework_ids": {"atlas": [], "attck": [], "owasp_llm": []},
 "source": "live", "mapper_run": "...",
 "procedure": {"id": "live_injection", "title": "...", "trigger": "...", "actions": [{"n": 1, "phase": "investigate", "owner": "Security Analyst", "step": "...", "tool": "...", "command": "python playbook_generation/playbook_tools.py show --alert 98495", "command_kind": "run", "verify": "...", "needs_approval": false}], "decisions": [...], "escalation": "...", "done_when": ["..."]},
 "generator": {"version": "pbgen-v5", "method": "llm", "model": "claude-haiku-5-5", "crosswalk": "crosswalk-v5-draft"},
 "generated_at": "..."}
```

Severity is recomputed with `mapper/severity.py`, so it matches the dashboard.
