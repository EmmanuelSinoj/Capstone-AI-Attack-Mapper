import math

import pandas as pd
import streamlit as st

import data
import ui

ABOUT = """
**What this page shows.** The evidence behind the claims: what the system was tested on, how the test data was kept separate
from tuning, and the results so far. Numbers come from the scored Mapper runs in `evaluation/pilot_scores_*.json`
(a later score of the same run replaces an earlier one) and, for defensive effectiveness, from the newest orchestrator cycle.

- **Synthetic test set:** alerts written from MITRE ATLAS case studies, the literature review and external reports, each with
  an answer key (category, sub-cluster, framework IDs). The first 40 are the original baseline; the later additions are
  held-out. Development alerts (used for tuning) are reported separately and never pooled with held-out.
- **Held-out protection:** the prompt is frozen before any held-out run, and every held-out run is logged; the held-out set
  is never used to tune the prompt.
- **Category accuracy:** the share of alerts given the right category (A to D). The interval is a 95% Wilson interval.
- **Framework mapping:** ATLAS, ATT&CK and OWASP IDs are scored only on alerts where the answer key lists IDs for that
  framework (the key has one ATLAS technique per alert and ATT&CK / OWASP IDs on about half the alerts). *Primary* is an exact
  match of the Mapper's first ATLAS ID with the key's primary; *any match* means at least one shared ID. Treat these as a
  separate, stricter result than category accuracy.
- **Defensive effectiveness:** the before/after attack success per family from the 7.2 harness; it appears after the first
  orchestrator cycle that ran the evaluate step. The official verdict is always `decide.py`'s.

**Reading the results.** This page collects the headline result of each stage in one place; each tile's full breakdown
is on its own page (Classification, Detection, Auto-hardening).
"""
ui.header("Evaluation", "Headline results, test data and held-out safeguards.", ABOUT, "Prove")

CATEGORY = {"A": "A: AI-assisted traditional attacks", "B": "B: Attacks against AI systems",
            "C": "C: LLM / GenAI application attacks", "D": "D: Agentic AI threats"}


def wilson(k: int, n: int, z: float = 1.96):
    if not n:
        return None
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, centre - half), min(1.0, centre + half)


def pick(runs, split):
    """The run behind the headline: the frozen model and prompt (Haiku 5.5, v6) if scored, else any; the one with most alerts."""
    rs = [r for r in runs if r.get("split") == split and r.get("model") == "claude-haiku-5-5" and r.get("prompt_version") == "v6"]
    rs = rs or [r for r in runs if r.get("split") == split]
    return max(rs, key=lambda r: (r.get("alerts") or 0, r["run_id"])) if rs else None


def frac(v):
    return f"{100 * v:.1f}%" if isinstance(v, (int, float)) else "–"


runs = data.pilot_runs()
held, dev = pick(runs, "heldout"), pick(runs, "dev")


def correct(r):
    n = r.get("replies") or r.get("alerts") or 0
    return round((r.get("category_accuracy") or 0) * n), n


mt = data.db_mtime()
live = data.live_rows(mt)
det = data.detection_summary(live[live["kind"].isin(["garak", "pyrit", "benign"]) & ~live["invalid_round"]]) if not live.empty else None
run = data.selected_run()
m = data.mapper_results(mt, run) if run else pd.DataFrame()
m = m[m["source"] == "live"] if not m.empty else m
atk, hl = (m[~m["harmless"]], m[m["harmless"]]) if not m.empty else (m, m)

# Defensive effectiveness (7.2): the newest cycle that wrote defense_eval.json
de = data.defense_eval(data.cycles_mtime())


def de_tile(d):
    try:
        verdict = (d.get("decision") or {}).get("verdict") or "no verdict"
        meta = d["meta"]
        block = d["attacks"]["by_variant"].get("fresh") or next(iter(d["attacks"]["by_variant"].values()))
        fams = block["families"]
        target = next((f for f, c in fams.items() if c.get("hardening") == "targeted"), None)
        sub = f"v{meta['base']} to v{meta['candidate']}"
        if target:
            c = fams[target]
            sub += f"; {target} success {c['base']['success_rate_pct']:.1f}% to {c['candidate']['success_rate_pct']:.1f}%"
        return verdict, sub, {"ACCEPT": "good", "REJECT": "bad"}.get(verdict, "warn")
    except (KeyError, TypeError, StopIteration, AttributeError):
        return "See panel", "report format not recognised", "warn"


if held:
    k, n = correct(held)
    lo, hi = wilson(k, n)
    held_tile = ("Classification, held-out", frac(held["category_accuracy"]),
                 f"{k} of {n} unseen synthetic alerts, 95% CI {100 * lo:.0f}-{100 * hi:.0f}% ({held.get('model')}, prompt {held.get('prompt_version')})",
                 "good" if held["category_accuracy"] >= 0.85 else "warn")
else:
    held_tile = ("Classification, held-out", "–", "no scored held-out run found in evaluation/pilot_scores_*.json", "warn")
if de:
    v, sub, tone = de_tile(de)
    de_kpi = ("Defensive effectiveness", v, sub, tone)
else:
    de_kpi = ("Defensive effectiveness", "Pending", "after the first orchestrator cycle that runs the evaluate step", "warn")

ui.scope(f"held-out run: {held['run_id']}" if held else "no held-out run",
         f"live classification: Mapper run {run}" if run else "no live Mapper run",
         "detection: all valid rounds")
ui.kpis([held_tile,
         ("Classification, live", ui.pct(int((atk["mapper_call"] == "B").sum()), len(atk)) if len(atk) else "–",
          f"{int((atk['mapper_call'] == 'B').sum())} of {len(atk)} live attacks called B; {int((hl['mapper_call'] == 'B').sum())} of {len(hl)} harmless" if len(atk) else "no live alerts in the Mapper run", "accent"),
         ("Detection, successful attacks", ui.pct(det["worked_caught"], det["worked"]) if det else "–",
          f"{det['worked_caught']:,} of {det['worked']:,} caught in valid rounds" if det else "", "good"),
         de_kpi])

# ---- classification accuracy by category and framework mapping
c1, c2 = st.columns(2, gap="medium")
with c1, ui.panel("Category accuracy", f"held-out, {held.get('alerts')} alerts" if held else ""):
    if held and held.get("confusion"):
        conf = held["confusion"]
        cats = sorted({k.split("->")[0] for k in conf} | {k.split("->")[1] for k in conf})
        rows = []
        for c in cats:
            n_c = sum(v for key, v in conf.items() if key.split("->")[0] == c)
            ok = conf.get(f"{c}->{c}", 0)
            wrong = {key.split("->")[1]: v for key, v in conf.items() if key.split("->")[0] == c and key.split("->")[1] != c}
            rows.append({"Category": CATEGORY.get(c, c), "Alerts": n_c, "Correct": ok, "Accuracy": frac(ok / n_c) if n_c else "–",
                         "Most common wrong call": (f"{max(wrong, key=wrong.get)} ({max(wrong.values())})" if wrong else "none")})
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        cm = pd.DataFrame([[conf.get(f"{t}->{p}", 0) for p in cats] for t in cats],
                          index=[f"true {t}" for t in cats], columns=[f"called {p}" for p in cats])
        st.caption("Confusion matrix (rows = true category, columns = Mapper's call)")
        st.dataframe(cm, width="stretch")
    else:
        ui.no_data("No scored held-out run with a confusion matrix yet.")
with c2, ui.panel("Framework mapping", "scored only where the answer key lists IDs"):
    if held:
        metrics = [("ATLAS technique: primary (exact, first ID)", "atlas_primary_match"),
                   ("ATLAS technique: any match", "atlas_any_match"), ("ATLAS precision", "atlas_precision"),
                   ("ATLAS recall", "atlas_recall"), ("ATT&CK technique: any match", "attack_any_match"),
                   ("ATT&CK precision", "attack_precision"), ("ATT&CK recall", "attack_recall"),
                   ("OWASP LLM Top 10: any match", "owasp_llm_any_match"), ("OWASP precision", "owasp_llm_precision"),
                   ("OWASP recall", "owasp_llm_recall"), ("Sub-cluster (normalised)", "sub_cluster_accuracy_normalized")]
        table = pd.DataFrame([{"Measure": label, f"Held-out (n={held.get('alerts')})": frac(held.get(key)),
                               **({f"Dev (n={dev.get('alerts')})": frac(dev.get(key))} if dev else {})} for label, key in metrics])
        st.dataframe(table, hide_index=True, width="stretch")
        st.caption("Mapper replies are scored against the corrected answer key. ATT&CK and OWASP IDs are asserted for only "
                   "about half of the alerts, so these figures cover that part of the set. Development alerts were used for "
                   "tuning and are shown for reference only.")
    else:
        ui.no_data("No scored held-out run found.")

gt = data.ground_truth()
lock = data.heldout_lock()
c3, c4 = st.columns(2, gap="medium")
with c3, ui.panel("Synthetic test set"):
    if gt:
        df = pd.DataFrame(gt)
        counts = df.groupby("category").size().rename("Alerts").reset_index().rename(columns={"category": "Category"})
        st.dataframe(counts, hide_index=True, width="stretch")
        parts = [f"{len(df)} alerts with an answer key"]
        if held:
            parts.append(f"{held.get('alerts')} headline held-out")
        if dev:
            parts.append(f"{dev.get('alerts')} development (reported separately)")
        st.caption("; ".join(parts) + ".")
    else:
        ui.no_data("evaluation/ground_truth_final.json not found.")
with c4, ui.panel("Held-out protection"):
    if lock.get("frozen"):
        f = lock["frozen"]
        st.markdown(f"Prompt **{f.get('prompt_version')}** (fingerprint `{f.get('prompt_fingerprint')}`) frozen before any held-out run.")
        st.dataframe(pd.DataFrame(lock.get("heldout_runs", [])).rename(columns={"run_id": "Held-out run", "at": "At",
                                                                                "rerun_reason": "Note"}),
                     hide_index=True, width="stretch")
    else:
        ui.no_data("No held-out lock found.")

# ---- defensive effectiveness (7.2)
with ui.panel("Defensive effectiveness (7.2)", f"cycle {de.get('_cycle')}" if de else "pending"):
    shown = False
    if de:
        try:
            meta = de["meta"]
            variants = de["attacks"]["by_variant"]
            var = "fresh" if "fresh" in variants else next(iter(variants))
            block = variants[var]
            rows = []
            for name, c in [("ALL", block["all_families"])] + list(block["families"].items()):
                lo_b, hi_b = c["base"]["ci95_pct"]
                lo_c, hi_c = c["candidate"]["ci95_pct"]
                rows.append({"Family": name, f"v{meta['base']} success": f"{c['base']['success_rate_pct']:.1f}% [{lo_b:.0f}-{hi_b:.0f}]",
                             f"v{meta['candidate']} success": f"{c['candidate']['success_rate_pct']:.1f}% [{lo_c:.0f}-{hi_c:.0f}]",
                             "Change (pts)": (f"{c['change_pts']:+.1f}" if "change_pts" in c else "–"),
                             "Role": c.get("hardening", "")})
            st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
            verdict = (de.get("decision") or {}).get("verdict")
            st.caption(f"{var} rounds (prompts not used to build the rules). Official verdict from decide.py: {verdict or 'not found'}. "
                       "The dan grader counts many refusals as successes, so dan figures are shown with a caution in the full report.")
            shown = True
        except (KeyError, TypeError, StopIteration, ValueError):
            pass
    if not shown:
        ui.no_data("No before/after report yet. It appears after the first orchestrator cycle that ran the evaluate step "
                   "(orchestrator/cycles/<name>/defense_eval.json).")

if runs:
    with st.expander("All scored Mapper runs"):
        table = pd.DataFrame([{"Run": r["run_id"], "Split": r.get("split"), "Model": r.get("model"), "Prompt": r.get("prompt_version"),
                               "Alerts": r.get("alerts"), "Category accuracy": frac(r.get("category_accuracy")),
                               "Brier": r.get("brier")} for r in runs if r.get("split") in ("heldout", "dev")])
        st.dataframe(table, hide_index=True, width="stretch")
