import streamlit as st

import data
import ui

ABOUT = """
**What this page shows.** The recommended response for each classified alert: what happened, the containment steps, and the
defensive control family it maps to (from the project's Category E controls crosswalk). Filter the list, then click a row to
read its playbook below. Alerts whose attack was already patched by auto-hardening note the action already taken.
"""
ui.header("Playbooks", "Response steps and recommended defensive controls for classified alerts.", ABOUT, "Respond")

LEVELS = {"full": "Full response", "attempt_blocked": "Attempt blocked", "check_false_alarm": "Check false alarm",
          "manual_review": "Manual review"}
SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}

mt = data.db_mtime()
pb = data.playbooks(mt)
if pb.empty:
    ui.no_data("No playbooks in the alert store yet. They appear here once playbook generation has run on classified alerts.")
    st.stop()

# One flat table; the full playbook (p) stays in the dict for the detail view.
pb["Level"] = pb["pb"].map(lambda p: LEVELS.get(p.get("response_level"), "–"))
pb["Severity"] = pb["pb"].map(lambda p: p.get("severity") or "–")
pb["Category"] = pb["category"].fillna(pb["pb"].map(lambda p: p.get("category"))).fillna("–")
pb["Source"] = pb["source"].fillna("–")
pb["Summary"] = pb["pb"].map(lambda p: " ".join(str(p.get("summary", "")).split()))

ui.scope(f"{len(pb):,} playbooks", "all classified alerts in the alert store")
ui.kpis([("Playbooks", f"{len(pb):,}", "alerts with a recommended response", None),
         ("Full response", f"{int((pb['Level'] == LEVELS['full']).sum()):,}", "attack worked or was not graded", None),
         ("Blocked / false alarm", f"{int(pb['Level'].isin([LEVELS['attempt_blocked'], LEVELS['check_false_alarm']]).sum()):,}",
          "lighter response: record and watch", None),
         ("Control families", f"{pb['control'].nunique()}", "distinct recommended controls", None)])

# ---- filters
def pick(label, col, order=None):
    vals = [v for v in pb[col].dropna().unique()]
    vals = sorted(vals, key=(lambda v: order.get(v, 99)) if order else str)
    return st.multiselect(label, vals, placeholder="All")

f1, f2, f3, f4 = st.columns(4)
with f1:
    sel_level = pick("Response level", "Level")
with f2:
    sel_sev = pick("Severity", "Severity", SEV_RANK)
with f3:
    sel_cat = pick("Category", "Category")
with f4:
    sel_src = pick("Source", "Source")
f5, f6 = st.columns([1, 2])
with f5:
    sel_ctl = pick("Recommended control", "control")
with f6:
    query = st.text_input("Search", placeholder="Alert id, probe, or words in the summary")

view = pb
for col, chosen in (("Level", sel_level), ("Severity", sel_sev), ("Category", sel_cat), ("Source", sel_src), ("control", sel_ctl)):
    if chosen:
        view = view[view[col].isin(chosen)]
if query.strip():
    q = query.strip().lower()
    hay = (view["id"].astype(str) + " " + view["probe_id"].fillna("") + " " + view["Summary"]).str.lower()
    view = view[hay.str.contains(q, regex=False)]
view = view.assign(_rank=view["Severity"].map(lambda s: SEV_RANK.get(s, 9))).sort_values(["_rank", "id"], ascending=[True, False])
view = view.reset_index(drop=True)

st.caption(f"Showing {len(view):,} of {len(pb):,} playbooks. Sorted by severity. Click a row to open it.")
if view.empty:
    ui.no_data("No playbooks match these filters.")
    st.stop()

show = view.rename(columns={"id": "Alert", "probe_id": "Probe", "control": "Recommended control"})[
    ["Alert", "Severity", "Level", "Category", "Source", "Probe", "Recommended control", "Summary"]].copy()
show["Summary"] = show["Summary"].str.slice(0, 110)
tsel = st.dataframe(ui.sev_style(show), hide_index=True, width="stretch", height=320, on_select="rerun", selection_mode="single-row",
                    column_config={"Alert": st.column_config.NumberColumn(width="small", format="%d"),
                                   "Severity": st.column_config.TextColumn(width="small"),
                                   "Level": st.column_config.TextColumn(width="small"),
                                   "Category": st.column_config.TextColumn(width="small"),
                                   "Source": st.column_config.TextColumn(width="small")})
rows = tsel.selection.rows if tsel and tsel.selection else []
r = view.iloc[rows[0] if rows and rows[0] < len(view) else 0]
p = r["pb"]

# ---- one playbook at a time
# Playbook v2 (pbgen-v5): a playbook may carry a "procedure" from the controls crosswalk: ordered actions with owner, tool,
# a fixed command and a check, plus decisions, escalation and done-when. Commands are shown with st.code (literal, copy
# button); every value from the playbook goes through st.text or st.code, st.markdown only shows fixed labels.
# check_playbook (generate and apply) also enforces the procedure's fixed vocabulary. Old playbooks render as before.
KIND = {"run": "ready to run", "fill_in": "fill in the <value> first", "template": "example for your system",
        "manual": "no command"}

with ui.panel(f"Alert {r['id']}", "The first row is shown until you pick another."):
    st.caption(f"{r['Severity']} severity · category {r['Category']} · {r['Level']} · {r['probe_id'] or r['Source']}")
    if p.get("summary"):
        st.text(str(p["summary"]))  # literal text: playbook text can echo attacker input

    proc = p.get("procedure")
    if proc:
        st.markdown("**Procedure**")
        st.text(f"{proc.get('title', '')}\nWhen it applies: {proc.get('trigger', '')}")
        after = {d.get("after"): d for d in proc.get("decisions") or []}
        for a in proc.get("actions") or []:
            flag = " · needs approval" if a.get("needs_approval") is True else ""
            st.markdown(f"**Step {int(a.get('n') or 0)}**")  # markdown only for fixed labels; data goes through st.text
            st.text(f"{str(a.get('phase', '')).capitalize()} · {a.get('owner', '')}{flag}\n{a.get('step', '')}")
            if a.get("command"):
                st.code(str(a["command"]), language="bash")
            st.caption(f"Tool: {a.get('tool') or '–'} · {KIND.get(a.get('command_kind'), '')} · Check: {a.get('verify') or '–'}")
            d = after.get(a.get("n"))
            if d:
                st.text(f"Decision: if {d.get('if')} -> {d.get('then')}" + (f"\nOtherwise: {d['else']}" if d.get("else") else ""))
        if proc.get("escalation"):
            st.markdown("**Escalate when**")
            st.text(str(proc["escalation"]))
        if proc.get("done_when"):
            st.markdown("**Done when**")
            st.text("\n".join(f"- {t}" for t in proc["done_when"]))

    st.markdown("**Recommendations for this alert**" if proc else "**Containment steps**")
    for i, s in enumerate(p.get("containment_steps") or [], 1):
        st.text(f"{i}. {s}")
    if p.get("follow_up"):
        st.text("Follow-up: " + "; ".join(map(str, p["follow_up"])))
    st.markdown("**Recommended control**")
    st.text(str(r["control"]) + (f"\n{p['control_description']}" if p.get("control_description") else ""))
    st.caption(f"Already hardened: {p.get('already_hardened', '–')}")
