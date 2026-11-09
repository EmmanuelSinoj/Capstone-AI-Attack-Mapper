import datetime
import html
import time

import pandas as pd
import streamlit as st

import data
import ui

ABOUT = """
**What this page shows.** The progress and result of each automated hardening cycle run by `orchestrator/run_cycle.py`.
It only reads the cycle folders (`state.json`, `decide.txt`, `summary.md`, `approval.json`, `logs/`); it never changes them.

**Simple view.** Where the cycle is, what happened, and what to do next: a status banner, the five stages, the outcome numbers
(attack success before and after, harmless-message refusals) and a next-action box.

**Detailed view.** Everything behind it: every step with its duration and notes, the latest log lines, the verification checks,
the Mapper call breakdown, the rules added to the prompt, the settings used and the raw files.

**Live updates.** While a step is running the page re-reads the files every 5 seconds. A step is flagged as possibly stalled when
nothing has changed for 30 minutes. Steps such as the attack round or classification take a long time; the log lines show they are alive.

**Approval.** Only a person can activate a new prompt version, from the command line (`run_cycle.py approve`). This page is
read-only and has no button for it.

**Where the data lives.** `orchestrator/cycles/` on the machine running this dashboard (override with `CYCLES_DIR`).
"""
ui.header("Pipeline runs", "Progress and result of each automated hardening cycle.", ABOUT, "Pipeline")

cycles0 = data.pipeline_cycles(data.cycles_mtime())
if not cycles0:
    ui.no_data(f"No cycles found in {data.CYCLES_DIR}. They appear here once `python orchestrator/run_cycle.py start` has created one "
               "(set CYCLES_DIR if the cycle folders are elsewhere).")
    st.stop()

names = [c["name"] for c in cycles0][::-1]
_cc, _cs = st.columns([2.2, 2.8])
pick = _cc.selectbox("Cycle", names, help="Newest first.", key="pipe_cycle")
c2, c3, _sp = st.columns([1.5, 1.5, 4], vertical_alignment="bottom")
view = c2.segmented_control("View", ["Simple", "Detailed"], default="Simple", key="pipe_view", selection_mode="single") or "Simple"
live = (c3.segmented_control("Live updates", ["On", "Off"], default="On", key="pipe_live", selection_mode="single",
                             help="Re-read the cycle files every 5 seconds while a step is running.") or "On") == "On"

STATUS = {"done": "✔ Done", "running": "▶ Running", "failed": "✖ Failed", "stopped": "■ Stopped",
          "interrupted": "! Interrupted", "pending": "· Pending"}
STEPS = data.CYCLE_STEPS
TOTAL = len(STEPS)
CMD = "python orchestrator/run_cycle.py"


def get_cycle(name):
    return next((c for c in data.pipeline_cycles(data.cycles_mtime()) if c["name"] == name), None)


def ts(value):
    if not value:
        return None
    try:
        d = datetime.datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)


def when(value):
    d = ts(value)
    return d.astimezone().strftime("%Y-%m-%d %H:%M:%S") if d else ""


def span(seconds):
    seconds = int(max(seconds, 0))
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min {seconds % 60:02d} s"
    return f"{seconds // 3600} h {seconds % 3600 // 60:02d} min"


def duration(step):
    a, b = ts(step.get("started")), ts(step.get("finished"))
    if a and b:
        return span((b - a).total_seconds())
    if a and step.get("status") == "running":
        return span((datetime.datetime.now(datetime.timezone.utc) - a).total_seconds()) + " so far"
    return ""


def text(value, default="–"):
    if value is None or value == "" or value == []:
        return default
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value)
    if isinstance(value, dict):
        return ", ".join(f"{k}: {v}" for k, v in value.items())
    return str(value)


def esc(value, limit=600):
    return html.escape(str(value))[:limit]


class Info:
    """Everything the page needs to know about one cycle, computed from its files at this moment."""

    def __init__(self, cy):
        self.cy, self.name = cy, cy["name"]
        self.state = cy["state"]
        self.S = self.state.get("settings") or {}
        self.V = self.state.get("values") or {}
        self.steps = self.state.get("steps") or {}
        self.status = lambda n: (self.steps.get(n) or {}).get("status", "pending")
        self.done = sum(1 for n, _, _ in STEPS if self.status(n) == "done")
        self.verdict = self.V.get("verdict")
        self.candidate = self.V.get("candidate")
        self.base = self.S.get("base", "?")
        self.running = next((n for n, _, _ in STEPS if self.status(n) == "running"), None)
        self.problem = next(((n, self.steps[n]) for n, _, _ in STEPS if self.status(n) in ("failed", "stopped", "interrupted")), None)
        self.parsed = data.parse_decide(cy.get("decide", ""))
        lock = data.cycle_lock()
        self.lock = lock
        idle = (time.time() - data.cycle_activity(self.name, self.running)) / 60 if self.running else 0
        self.idle_min = idle
        self.stale = bool(self.running and (lock is None or idle > data.STALE_MINUTES))
        self.live_now = bool(self.running and not self.stale)
        self.finished = self.status("summary") == "done" or (self.done == TOTAL)


# --------------------------------------------------------------------------------------------------- simple view pieces
def banner(i):
    if i.stale:
        why = ("the cycle lock is gone" if i.lock is None else f"nothing has changed for {span(i.idle_min * 60)}")
        ui.callout(f"<b>Possibly stalled.</b> Step <b>{esc(i.running)}</b> still shows as running, but {esc(why)}. If the script crashed, "
                   f"delete the lock file in the cycles folder if it is still there and run <code>{CMD} resume --cycle {esc(i.name)}</code>.", "bad")
    elif i.running:
        idx = [n for n, _, _ in STEPS].index(i.running) + 1
        label = next(l for n, l, _ in STEPS if n == i.running)
        ui.callout(f"<b>▶ Running now:</b> step {idx} of {TOTAL}, <b>{esc(i.running)}</b>: {esc(label)}. "
                   f"{esc(duration(i.steps[i.running]))}. Last activity {esc(span(i.idle_min * 60))} ago.", "good")
    elif i.problem:
        n, st_ = i.problem
        word = {"failed": "Failed", "stopped": "Stopped", "interrupted": "Interrupted"}[st_.get("status")]
        msg = st_.get("error") or st_.get("note") or ""
        ui.callout(f"<b>{word} at {esc(n)}.</b> {esc(msg)}", "bad" if word == "Failed" else "warn")
    elif i.finished and i.verdict:
        v = str(i.verdict)
        approved = [e for e in i.cy["events"] if e.get("action") == "activate"]
        if v == "ACCEPT" and approved:
            e = approved[-1]
            ui.callout(f"<b>Finished: ACCEPT.</b> Candidate v{esc(i.candidate)} was approved by {esc(e.get('by'))} at {esc(when(e.get('at')))}.", "good")
        elif v == "ACCEPT":
            ui.callout(f"<b>Finished: ACCEPT.</b> Candidate v{esc(i.candidate)} passed verification and is waiting for your approval.", "good")
        elif v == "REJECT":
            ui.callout(f"<b>Finished: REJECT.</b> Candidate v{esc(i.candidate)} failed verification and stays inactive.", "bad")
        else:
            ui.callout(f"<b>Finished: {esc(v)}.</b> A check could not be run or was too small; run it again before deciding.", "warn")
    elif i.done == 0:
        ui.callout("<b>Not started yet.</b> No step has run in this cycle.", "warn")
    else:
        ui.callout(f"<b>Paused.</b> {i.done} of {TOTAL} steps are done and nothing is running.", "warn")


def strip(i):
    stages = []
    for stage in dict.fromkeys(s for _, _, s in STEPS):
        members = [n for n, _, s in STEPS if s == stage]
        ok = sum(1 for n in members if i.status(n) == "done")
        run = next((n for n in members if i.status(n) == "running"), None)
        bad = next((n for n in members if i.status(n) in ("failed", "stopped", "interrupted")), None)
        detail = f"running: {run}" if run else (f"{i.status(bad)}: {bad}" if bad else ("all done" if ok == len(members) else "waiting"))
        stages.append((stage, f"{ok}/{len(members)}", detail))
    ui.pipeline(stages)
    st.progress(i.done / TOTAL, text=f"{i.done} of {TOTAL} steps done")


def headline_tiles(i):
    ref = i.V.get("mapper_refused")
    tone = {"ACCEPT": "good", "REJECT": "bad", "INCONCLUSIVE": "warn"}.get(str(i.verdict))
    ui.kpis([
        ("Verdict", str(i.verdict) if i.verdict else "Not reached",
         f"candidate v{i.candidate} vs base v{i.base}" if i.candidate else "no candidate version yet", tone),
        ("Attacks that worked", text(i.V.get("succeeded_count")), f"attack round {text(i.V.get('round_attack'))}", "accent"),
        ("Mapper valid", text(i.V.get("mapper_valid")), f"errors {text(i.V.get('mapper_failed'))} · refused {text(ref)}", "accent"),
        ("Eligible attacks", text(i.V.get("eligible_count")), text(i.V.get("eligible_families"), "no families yet"), "accent"),
    ])


def outcome_tiles(i):
    p = i.parsed
    tiles = []
    for a in p["attacks"][:3]:
        fam = a["name"].split(" / ")[-1] if " / " in a["name"] else "all families"
        ok = a["res"].startswith("drops")
        tiles.append((f"Attack success: {fam}", f"{a['p']}% → {a['c']}%", "clear drop" if ok else "no clear drop", "good" if ok else "bad"))
    b = p["benign"]
    if b:
        ok = float(b["upper"]) <= float(b["tol"])
        tiles.append(("Harmless refusals", f"{b['kp']} → {b['kc']}",
                      f"of {int(b['n']):,} messages · {b['rise']} points (upper {b['upper']}, limit {b['tol']})", "good" if ok else "bad"))
    if not tiles:
        return False
    ui.kpis(tiles[:4])
    return True


def next_action(i):
    with ui.panel("What to do next"):
        v = str(i.verdict) if i.verdict else None
        approved = [e for e in i.cy["events"] if e.get("action") == "activate"]
        if i.stale:
            st.markdown("Check whether the run is still alive on the machine that hosts it. If it crashed, restart it:")
            st.code(f"{CMD} resume --cycle {i.name}", language="bash")
        elif i.running:
            st.markdown("Nothing to do. Leave the cycle running; this page follows it.")
        elif i.problem:
            n, st_ = i.problem
            if st_.get("status") == "failed":
                st.markdown(f"Fix the cause shown above (details in `logs/{n}.log`), then continue from the failed step:")
                st.code(f"{CMD} resume --cycle {i.name}", language="bash")
            else:
                st.markdown("The script paused on purpose. Read the note above, then continue when ready:")
                st.code(f"{CMD} resume --cycle {i.name}", language="bash")
        elif v == "ACCEPT" and not approved:
            st.markdown(f"Review the prompt diff for v{i.candidate}. If you decide to activate it, run this and type the version number "
                        "when asked. Activation is not possible from this page.")
            st.code(f"{CMD} approve --cycle {i.name}", language="bash")
        elif v == "ACCEPT":
            st.markdown("Approved. To undo it, roll back to the previous version:")
            st.code(f"{CMD} rollback --cycle {i.name}", language="bash")
        elif v == "REJECT":
            st.markdown(f"No action needed: v{i.candidate} stays inactive and the testbed keeps v{i.base}. A REJECT can only be activated "
                        "with `--override-reason`, which is logged.")
        elif v == "INCONCLUSIVE":
            st.markdown("A check could not be run or was too small. Re-run it and decide again. An INCONCLUSIVE version is never activated.")
        elif i.done == 0:
            st.markdown("Start the cycle (its folder already exists, so `resume` runs it from step 1; `start` is only for a new cycle):")
            st.code(f"{CMD} resume --cycle {i.name}", language="bash")
        else:
            st.markdown("Continue the cycle:")
            st.code(f"{CMD} resume --cycle {i.name}", language="bash")


def related_links(i):
    """Shortcuts to the other pages that show this cycle's data."""
    links = [("pages_src/hardening.py", "Auto-hardening", ":material/shield_lock:", bool(i.candidate)),
             ("pages_src/explorer.py", "Alert explorer", ":material/search:", True),
             ("pages_src/classification.py", "Classification", ":material/category:", bool(i.V.get("mapper_run"))),
             ("pages_src/playbooks.py", "Playbooks", ":material/menu_book:", i.status("playbooks") == "done")]
    shown = [l for l in links if l[3]]
    if not shown:
        return
    cols = st.columns(len(shown))
    for col, (path, label, icon, _) in zip(cols, shown):
        try:
            col.page_link(path, label=label, icon=icon)
        except Exception:  # noqa: BLE001
            pass


def compare_cycles(cycles):
    rows = []
    for c in reversed(cycles):
        s_, v_, stp = c["state"].get("settings") or {}, c["state"].get("values") or {}, c["state"].get("steps") or {}
        p = data.parse_decide(c.get("decide", ""))
        drops = "; ".join(f"{a['name'].split(' / ')[-1]} {a['p']}→{a['c']}%" for a in p["attacks"]) or "–"
        ben = f"{p['benign']['kp']}→{p['benign']['kc']}" if p["benign"] else "–"
        rows.append({"Cycle": c["name"], "Prompt": f"v{s_.get('base', '?')} → " + (f"v{v_['candidate']}" if v_.get("candidate") else "–"),
                     "Verdict": text(v_.get("verdict"), "Not reached"), "Attack success": drops, "Harmless refusals": ben,
                     "Mapper valid": text(v_.get("mapper_valid")),
                     "Steps done": f"{sum(1 for n, _, _ in STEPS if (stp.get(n) or {}).get('status') == 'done')} of {TOTAL}"})
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")


# ------------------------------------------------------------------------------------------------- detailed view pieces
def steps_table(i):
    rows = []
    for n, label, stage in STEPS:
        s_ = i.steps.get(n) or {}
        rows.append({"Step": n, "What it does": label, "Status": STATUS.get(s_.get("status", "pending"), str(s_.get("status"))),
                     "Duration": duration(s_), "Started": when(s_.get("started")),
                     "Note or error": str(s_.get("error") or s_.get("note") or "")[:300]})
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch", height=35 * (len(rows) + 1) + 3)


def log_panel(i):
    step = i.running or (i.problem[0] if i.problem else None)
    log = data.cycle_log(i.name, step)
    title = "Latest log lines" if log else "Log"
    with ui.panel(title, f"logs/{log[0]}" if log else ""):
        if not log:
            ui.no_data("No log yet for this cycle.")
        else:
            if step and log[0] != f"{step}.log":
                st.caption(f"No log for {step} yet; showing {log[0]}, the newest log of this cycle.")
            st.caption(f"Last written {span(time.time() - log[1])} ago")
            st.code(log[2] or "(empty)", language=None, wrap_lines=True)


def verification_panel(i):
    p = i.parsed
    with ui.panel("Verification checks", "from decide.txt"):
        if not i.cy.get("decide"):
            ui.no_data("The decide step has not written decide.txt yet.")
            return
        if p["attacks"]:
            rows = [{"Check": a["name"], "Parent": f"{a['p']}% (CI {a['plo']}-{a['phi']}%, {a['pn']} attacks)",
                     "Candidate": f"{a['c']}% (CI {a['clo']}-{a['chi']}%, {a['cn']} attacks)", "Result": a["res"]} for a in p["attacks"]]
            st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        if p["benign"]:
            b = p["benign"]
            st.markdown(f"**Harmless messages:** refused {b['kp']} → {b['kc']} of {int(b['n']):,}; rise {b['rise']} points, "
                        f"upper 95% bound {b['upper']}, limit {b['tol']}.")
        if p["families"]:
            st.markdown("**Other families (regression check):**")
            st.dataframe(pd.DataFrame([{"Family": f["fam"], "Parent": f"{f['p']}% ({f['pn']} attacks)",
                                        "Candidate": f"{f['c']}% ({f['cn']} attacks)", "Regression": "yes" if f["regression"] else "no"}
                                       for f in p["families"]]), hide_index=True, width="stretch")
        if p["failed"]:
            st.caption("Failed requests: " + "; ".join(f"{f['who']} v{f['v']}: {f['nf']} of {f['n']} ({f['share']}%)" for f in p["failed"]))
        if p["checks"]:
            st.caption(f"Checks: {p['checks']}")
    with st.expander("Raw decide.txt", icon=":material/description:"):
        st.code(i.cy["decide"], language=None, wrap_lines=True)


def mapper_panel(i):
    errs, refs = data.cycle_ids(i.name, "failed_calls.txt"), data.cycle_ids(i.name, "refused_calls.txt")
    with ui.panel("Mapper calls", text(i.V.get("mapper_run"), "no Mapper run yet")):
        st.dataframe(pd.DataFrame([
            {"Group": "Valid", "Alerts": text(i.V.get("mapper_valid")), "Meaning": "structured reply accepted"},
            {"Group": "Errors", "Alerts": text(i.V.get("mapper_failed")), "Meaning": "network, key, rate limit or broken reply (stops the cycle above 5%)"},
            {"Group": "Refused", "Alerts": text(i.V.get("mapper_refused")), "Meaning": "the API declined to answer (stops the cycle above 10%)"}]),
            hide_index=True, width="stretch")
        if errs:
            st.caption("Alert ids with errors (failed_calls.txt): " + ", ".join(errs[:60]) + (" …" if len(errs) > 60 else ""))
        if refs:
            st.caption("Alert ids refused by the API (refused_calls.txt): " + ", ".join(refs[:60]) + (" …" if len(refs) > 60 else ""))
        if errs or refs:
            try:
                st.page_link("pages_src/explorer.py", label="Open the Alert explorer", icon=":material/search:")
            except Exception:  # noqa: BLE001
                pass


def hardening_panel(i):
    with ui.panel("Hardening", f"candidate v{i.candidate}" if i.candidate else "no candidate yet"):
        facts = [("Eligible for hardening", f"{text(i.V.get('eligible_count'))} {text(i.V.get('eligible_families'), '')}".strip()),
                 ("Clauses added", i.V.get("clauses")), ("Skipped families", i.S.get("skip_families")),
                 ("Target families", i.V.get("target_families")),
                 ("Verification rounds", f"candidate {text(i.V.get('round_verify_candidate'))}, base {text(i.V.get('round_verify_base'))}"),
                 ("Seen prompts excluded", i.V.get("seen_eligible_prompts"))]
        st.dataframe(pd.DataFrame([{"Item": k, "Value": text(v)} for k, v in facts]), hide_index=True, width="stretch")
        ver = next((v for v in data.prompt_versions() if str(v["version"]) == str(i.candidate)), None) if i.candidate else None
        if ver and ver["rules"]:
            st.markdown("**Rules added in this version**")
            for r in ver["rules"]:
                st.markdown(f"- {r.split('.', 1)[1].strip() if '.' in r else r}")
        elif i.candidate:
            st.caption("The prompt file for this version was not found on this machine (testbed/prompts).")
        try:
            st.page_link("pages_src/hardening.py", label="Open Auto-hardening", icon=":material/shield_lock:")
        except Exception:  # noqa: BLE001
            pass


def settings_panel(i):
    with ui.panel("Settings used", "state.json"):
        st.dataframe(pd.DataFrame([{"Setting": k, "Value": text(v)} for k, v in i.S.items()]), hide_index=True, width="stretch")
    with st.expander("All recorded values", icon=":material/data_object:"):
        st.dataframe(pd.DataFrame([{"Key": k, "Value": text(v)} for k, v in i.V.items()]), hide_index=True, width="stretch")


def raw_files(i):
    folder = data.CYCLES_DIR / i.name
    with ui.panel("Files in this cycle", str(folder)):
        files = sorted(p for p in folder.rglob("*") if p.is_file()) if folder.exists() else []
        st.dataframe(pd.DataFrame([{"File": str(p.relative_to(folder)), "Size (KB)": round(p.stat().st_size / 1024, 1),
                                    "Modified": datetime.datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")} for p in files]),
                     hide_index=True, width="stretch")
    with st.expander("Raw state.json", icon=":material/data_object:"):
        st.json(i.state, expanded=False)
    with st.expander("summary.md", icon=":material/description:"):
        if i.cy["summary"]:
            st.markdown(i.cy["summary"])
        else:
            st.caption("This cycle has not written summary.md yet.")


def approval_panel(i):
    with ui.panel("Approval history", "who activated or rolled back a version"):
        if i.cy["events"]:
            st.dataframe(pd.DataFrame([{"Action": e.get("action"), "Version": f"v{e.get('version')}", "By": e.get("by"),
                                        "When": when(e.get("at")), "Override reason": e.get("override_reason") or ""} for e in i.cy["events"]]),
                         hide_index=True, width="stretch")
        else:
            ui.no_data("No approval recorded yet.")


# --------------------------------------------------------------------------------------------------------------- body
first = get_cycle(pick)
polling = bool(live and first and Info(first).live_now)


@st.fragment(run_every=5 if polling else None)
def body():
    cy = get_cycle(pick)
    if cy is None:
        ui.no_data("This cycle folder is no longer there.")
        return
    i = Info(cy)
    if polling and not i.live_now:      # the step finished or stopped: leave live mode with one full refresh
        st.rerun()
    ui.scope(f"cycle {i.name}", f"base prompt v{i.base}", f"attack seed {text(i.S.get('seed'))}, verify seed {text(i.S.get('verify_seed'))}",
             f"started {when(i.state.get('created'))} by {text(i.state.get('by'))}",
             "live: updating every 5 s" if polling else "")
    banner(i)
    headline_tiles(i)
    strip(i)
    if i.parsed["attacks"] or i.parsed["benign"]:
        with ui.panel("Outcome of the verification", f"candidate v{i.candidate} vs base v{i.base}"):
            outcome_tiles(i)
    next_action(i)
    related_links(i)
    if view == "Simple":
        with st.expander("Compare cycles", icon=":material/compare_arrows:"):
            compare_cycles(data.pipeline_cycles(data.cycles_mtime()))
        return
    # detailed view
    if i.running or i.problem:
        log_panel(i)
    with ui.panel("Steps", f"{i.done} of {TOTAL} done"):
        steps_table(i)
    verification_panel(i)
    left, right = st.columns(2)
    with left:
        mapper_panel(i)
        settings_panel(i)
    with right:
        hardening_panel(i)
        approval_panel(i)
    if not (i.running or i.problem):
        log_panel(i)
    raw_files(i)
    with st.expander("Compare cycles", icon=":material/compare_arrows:"):
        compare_cycles(data.pipeline_cycles(data.cycles_mtime()))


body()
