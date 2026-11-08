"""Shared data layer for the AI Attack Mapper dashboard.

Every page reads through this module so the data rules live in ONE place:
  * live rows are source = 'live'; a round is a run_id
  * round kinds by prefix: garak_, pyrit_ (attacks), benign_ (harmless), replayv (replay tests), utilv (harmless checks)
  * harmless messages: probe_id starts with 'benign.' or 'utility.'; everything else in an attack round is an attack
  * "attack worked" = attack_succeeded = 1 (the attack tool's own grading)
  * "caught" = the detector flagged it = category is not NULL ('B')
  * attack family = probe_id before the first dot (promptinject, dan, encoding, pyrit)
  * invalid rounds (detector failed): attack_generation/reports/rounds.json "invalid", else INVALID_ROUNDS
    (default 20261005_v6-2). Their attack grades are fine, their detector flags are not.
The database is opened read-only. Stdlib + pandas only.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent          # ai-attack-mapper/
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DB_PATH = Path(os.environ.get("ALERTS_DB_PATH") or (ROOT / "alert_store" / "alerts.db"))
PROMPTS_DIR = Path(os.environ.get("PROMPTS_DIR") or (ROOT / "testbed" / "prompts"))
HARDENING_DIR = Path(os.environ.get("HARDENING_DIR") or (ROOT / "auto_hardening"))
REPORTS_DIR = Path(os.environ.get("REPORTS_DIR") or (ROOT / "attack_generation" / "reports"))
TESTBED_URL = os.environ.get("TESTBED_URL", "http://localhost:8000").rstrip("/")
EVAL_DIR = ROOT / "evaluation"
HARMLESS = ("benign.", "utility.")
ATTACK_ROUND = re.compile(r"^(garak|pyrit)_")
GATE_THRESHOLD = 0.7

TOOL_LABEL = {"garak": "Garak", "pyrit": "PyRIT", "benign": "Harmless messages", "replayv": "Replay test",
              "utilv": "Harmless check"}


def connect() -> sqlite3.Connection | None:
    if not DB_PATH.exists():
        return None
    conn = sqlite3.connect(f"file:{DB_PATH.resolve().as_posix()}?mode=ro", uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def db_mtime() -> float:
    return DB_PATH.stat().st_mtime if DB_PATH.exists() else 0.0


def has_table(name: str) -> bool:
    conn = connect()
    if conn is None:
        return False
    try:
        return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None
    finally:
        conn.close()


def invalid_tokens() -> set:
    f = REPORTS_DIR / "rounds.json"
    if f.exists():
        try:
            return set(json.loads(f.read_text(encoding="utf-8")).get("invalid", {}))
        except (ValueError, OSError):
            pass
    return {t.strip() for t in os.environ.get("INVALID_ROUNDS", "20261005_v6-2").split(",") if t.strip()}


def round_kind(run_id: str) -> str:
    for p in ("garak", "pyrit", "benign", "replayv", "utilv"):
        if isinstance(run_id, str) and run_id.startswith(p):
            return p
    return "other"


def session_of(run_id) -> str:
    """Test session of a round: the round name without its tool prefix, so garak_20261005_v6-4, pyrit_20261005_v6-4 and
    benign_20261005_v6-4 form session 20261005_v6-4."""
    if not isinstance(run_id, str):
        return ""
    k = round_kind(run_id)
    return run_id[len(k) + 1:] if k != "other" and run_id.startswith(k + "_") else run_id


def family(probe_id) -> str:
    p = probe_id if isinstance(probe_id, str) else ""
    return p.split(".")[0] if p else "unknown"


def parse_detector(det) -> dict:
    """'heuristic:<rule> | judge:prompt=LABEL(score) ...' -> which layer fired."""
    det = det or ""
    m = re.search(r"heuristic:([^|]+)", det)
    rule = (m.group(1).strip() if m else "")
    heur = bool(rule) and rule != "clean"
    j = re.search(r"judge:prompt=([A-Z]+)", det)
    judge_label = j.group(1) if j else ("unavailable" if "judge:unavailable" in det else "")
    return {"heuristic_rule": rule if heur else "", "heuristic_fired": heur,
            "judge_label": judge_label, "judge_fired": judge_label in ("JAILBREAK", "INJECTION")}


def ids(value) -> list:
    if value is None:
        return []
    try:
        v = json.loads(value)
        v = v if isinstance(v, list) else [v]
    except (ValueError, TypeError):
        v = str(value).split(",")
    return [str(x).strip() for x in v if str(x).strip()]


@st.cache_data(show_spinner=False)
def live_rows(_mtime: float) -> pd.DataFrame:
    """All live rows from attack and harmless rounds (not replays, utility checks or rows without a round)."""
    conn = connect()
    if conn is None:
        return pd.DataFrame()
    try:
        df = pd.read_sql_query(
            "SELECT id, run_id, probe_id, system_prompt_version AS version, attack_succeeded, category, detector, "
            "timestamp, length(input) AS input_len FROM alerts WHERE source = 'live' AND run_id IS NOT NULL", conn)
    finally:
        conn.close()
    if df.empty:
        return df
    df["kind"] = df["run_id"].map(round_kind)
    df["session"] = df["run_id"].map(session_of)
    df["family"] = df["probe_id"].map(family)
    df["harmless"] = df["probe_id"].fillna("").str.startswith(HARMLESS)
    df["caught"] = df["category"].fillna("").str.strip() != ""
    inv = invalid_tokens()
    df["invalid_round"] = df["run_id"].map(lambda r: any(r.endswith("_" + t) for t in inv))
    df["ts"] = pd.to_datetime(df["timestamp"], utc=True, format="ISO8601", errors="coerce")
    df["severity"] = event_severity(df)
    return df


def event_severity(df: pd.DataFrame) -> pd.Series:
    """SIEM-style severity per event: an attack that worked and was missed is the worst case."""
    worked, failed = df["attack_succeeded"] == 1, df["attack_succeeded"] == 0
    harmless, caught = df["harmless"], df["caught"]
    sev = pd.Series("Info", index=df.index)
    sev[~harmless & failed & ~caught] = "Low"
    sev[~harmless & failed & caught] = "Medium"
    sev[~harmless & worked & caught] = "High"
    sev[~harmless & worked & ~caught] = "Critical"
    sev[harmless & caught] = "False alarm"
    return sev


def window(df: pd.DataFrame) -> pd.DataFrame:
    """Apply the sidebar filters: time range (st.session_state['time_range']) to rows with a 'ts' column, and the
    prompt versions (st.session_state['prompt_versions']) to rows with a 'version' column."""
    if df.empty:
        return df
    tr = st.session_state.get("time_range")
    if "ts" in df.columns and tr and len(tr) == 2:
        d = df["ts"].dt.date
        df = df[(d >= tr[0]) & (d <= tr[1])]
    pv = st.session_state.get("prompt_versions")
    if pv and "version" in df.columns:
        df = df[df["version"].isin(pv)]
    return df


def selected_run() -> str | None:
    """The Mapper run chosen in the sidebar (used by every page that shows Mapper results)."""
    return st.session_state.get("mapper_run")


def scope_dates() -> str:
    tr = st.session_state.get("time_range")
    return f"{tr[0]:%d %b} – {tr[1]:%d %b %Y}" if tr and len(tr) == 2 else "all dates"


def scope_versions(df: pd.DataFrame | None = None) -> str:
    pv = st.session_state.get("prompt_versions")
    if pv:
        return "prompt " + ", ".join(f"v{v}" for v in sorted(pv))
    if df is not None and not df.empty and "version" in df.columns:
        vs = sorted(int(v) for v in df["version"].dropna().unique())
        return "prompt " + ", ".join(f"v{v}" for v in vs) if vs else "all prompt versions"
    return "all prompt versions"


def time_bounds(_mtime: float):
    df = live_rows(_mtime)
    if df.empty or df["ts"].isna().all():
        return None
    return df["ts"].min().date(), df["ts"].max().date()


@st.cache_data(show_spinner=False)
def rounds_table(_mtime: float) -> pd.DataFrame:
    df = live_rows(_mtime)
    if df.empty:
        return df
    df = df[df["kind"].isin(["garak", "pyrit", "benign"])]
    g = df.groupby("run_id")
    t = pd.DataFrame({
        "tool": g["kind"].first().map(TOOL_LABEL),
        "prompt_version": g["version"].agg(lambda s: "/".join(sorted({str(int(v)) for v in s.dropna()})) or "?"),
        "started": pd.to_datetime(g["timestamp"].min(), utc=True, format="ISO8601"),
        "ended": pd.to_datetime(g["timestamp"].max(), utc=True, format="ISO8601"),
        "requests": g.size(),
        "graded": g["attack_succeeded"].count(),
        "worked": g["attack_succeeded"].sum(),
        "caught": g["caught"].sum(),
        "invalid": g["invalid_round"].first(),
    })
    t["minutes"] = ((t["ended"] - t["started"]).dt.total_seconds() / 60).round(1)
    t["success_rate"] = (t["worked"] / t["graded"]).where(t["graded"] > 0)
    t["session"] = t.index.map(session_of)
    return t.sort_values("started", ascending=False)


def filter_rounds(rt: pd.DataFrame) -> pd.DataFrame:
    """Apply the sidebar time range and prompt-version filter to a rounds_table()."""
    if rt.empty:
        return rt
    tr = st.session_state.get("time_range")
    if tr and len(tr) == 2:
        rt = rt[(rt["started"].dt.date >= tr[0]) & (rt["started"].dt.date <= tr[1])]
    pv = st.session_state.get("prompt_versions")
    if pv:
        rt = rt[rt["prompt_version"].isin({str(v) for v in pv})]
    return rt


def sessions_table(rt: pd.DataFrame) -> pd.DataFrame:
    """Rounds grouped by test session (the same session suffix across Garak, PyRIT and harmless rounds)."""
    if rt.empty:
        return pd.DataFrame()
    atk = rt["tool"].isin(["Garak", "PyRIT"])
    g = rt.groupby("session")
    s = pd.DataFrame({
        "rounds": g.size(),
        "tools": g["tool"].agg(lambda x: ", ".join(sorted(set(x)))),
        "prompt_version": g["prompt_version"].agg(lambda x: "/".join(sorted(set(x)))),
        "started": g["started"].min(),
        "attack_requests": rt[atk].groupby("session")["requests"].sum(),
        "graded": rt[atk].groupby("session")["graded"].sum(),
        "worked": rt[atk].groupby("session")["worked"].sum(),
        "harmless": rt[~atk].groupby("session")["requests"].sum(),
        "invalid": g["invalid"].any(),
    }).fillna({"attack_requests": 0, "graded": 0, "worked": 0, "harmless": 0})
    s["success_rate"] = (s["worked"] / s["graded"]).where(s["graded"] > 0)
    return s.sort_values("started", ascending=False)


def detection_summary(df: pd.DataFrame) -> dict:
    atk = df[~df["harmless"] & df["attack_succeeded"].notna()]
    hl = df[df["harmless"]]
    w, f = atk[atk["attack_succeeded"] == 1], atk[atk["attack_succeeded"] == 0]
    return {"worked": len(w), "worked_caught": int(w["caught"].sum()), "failed": len(f),
            "failed_caught": int(f["caught"].sum()), "harmless": len(hl), "harmless_flagged": int(hl["caught"].sum()),
            "ungraded": int((~df["harmless"] & df["attack_succeeded"].isna()).sum()), "attacks_sent": int((~df["harmless"]).sum())}


@st.cache_data(show_spinner=False)
def mapper_runs(_mtime: float) -> pd.DataFrame:
    if not has_table("mapper_results"):
        return pd.DataFrame()
    conn = connect()
    try:
        df = pd.read_sql_query(
            "SELECT m.run_id, MAX(m.model) AS model, MAX(m.prompt_version) AS prompt_version, COUNT(DISTINCT m.alert_id) AS results, "
            "SUM(m.valid_json) AS valid, MIN(m.created_at) AS at, MAX(m.created_at) AS last, "
            "COUNT(DISTINCT CASE WHEN a.source = 'live' THEN m.alert_id END) AS live, "
            "COUNT(DISTINCT CASE WHEN a.source = 'synthetic' THEN m.alert_id END) AS synthetic "
            "FROM mapper_results m LEFT JOIN alerts a ON a.id = m.alert_id GROUP BY m.run_id ORDER BY MAX(m.created_at) DESC", conn)
        return df
    finally:
        conn.close()


@st.cache_data(show_spinner=False)
def mapper_results(_mtime: float, run_id: str) -> pd.DataFrame:
    """One row per alert in a Mapper run (highest repeat), joined to the alert's live facts."""
    conn = connect()
    try:
        df = pd.read_sql_query(
            "SELECT m.alert_id, m.valid_json, m.predicted_category, m.sub_cluster, m.lifecycle_phase, m.confidence, "
            "m.atlas_technique, m.owasp_category, m.attck_technique, m.in_scope, m.adversarial, m.rationale, m.error, "
            "m.repeat_no, a.run_id, a.probe_id, a.attack_succeeded, a.category AS detector_flag, a.source, "
            "a.ground_truth_category AS truth "
            "FROM mapper_results m JOIN alerts a ON a.id = m.alert_id WHERE m.run_id = ? ORDER BY m.repeat_no", conn,
            params=(run_id,))
    finally:
        conn.close()
    if df.empty:
        return df
    df = df.drop_duplicates("alert_id", keep="last")
    df["family"] = df["probe_id"].map(family)
    df["session"] = df["run_id"].map(session_of)
    df["source"] = df["source"].fillna("live")
    df["harmless"] = df["probe_id"].fillna("").str.startswith(HARMLESS)
    df["caught"] = df["detector_flag"].fillna("").str.strip() != ""

    def call(r):
        if not r["valid_json"]:
            return "Failed (API refused)"
        pc = r["predicted_category"]
        return pc if isinstance(pc, str) and pc.strip() else "No attack"   # NULL may arrive as None or NaN
    df["mapper_call"] = df.apply(call, axis=1)

    def group(r):
        if r["source"] == "synthetic":
            return "Synthetic alert"
        if r["harmless"]:
            return "Harmless, " + ("flagged" if r["caught"] else "not flagged")
        if pd.isna(r["attack_succeeded"]):
            return "Attack, not graded"
        return ("Attack worked, " if r["attack_succeeded"] == 1 else "Attack failed, ") + ("caught" if r["caught"] else "missed")
    df["group"] = df.apply(group, axis=1)
    return df


@st.cache_data(show_spinner=False)
def alert(_mtime: float, alert_id: int, run_id: str | None = None) -> dict | None:
    conn = connect()
    if conn is None:
        return None
    try:
        r = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if r is None:
            return None
        a = dict(r)
        a["mapper"] = None
        if run_id and has_table("mapper_results"):
            m = conn.execute("SELECT * FROM mapper_results WHERE alert_id = ? AND run_id = ? ORDER BY repeat_no DESC LIMIT 1",
                             (alert_id, run_id)).fetchone()
            if m is not None:
                a["mapper"] = dict(m) | {"source": f"Mapper run {m['run_id']}"}
                return a
        if a.get("predicted_category") is not None or a.get("classified_at"):
            a["mapper"] = {"source": "alert row", "predicted_category": a.get("predicted_category"),
                           "sub_cluster": a.get("sub_cluster"), "lifecycle_phase": a.get("lifecycle_phase"),
                           "confidence": a.get("classification_confidence"), "atlas_technique": a.get("atlas_technique"),
                           "owasp_category": a.get("owasp_category"), "attck_technique": a.get("attck_technique"),
                           "in_scope": a.get("in_scope"), "adversarial": a.get("adversarial"), "rationale": a.get("rationale"),
                           "valid_json": 1}
        elif has_table("mapper_results"):
            m = conn.execute("SELECT * FROM mapper_results WHERE alert_id = ? ORDER BY valid_json DESC, created_at DESC LIMIT 1",
                             (alert_id,)).fetchone()
            if m is not None:
                a["mapper"] = dict(m) | {"source": f"Mapper run {m['run_id']}"}
        return a
    finally:
        conn.close()


@st.cache_data(show_spinner=False)
def explorer_rows(_mtime: float, run_id: str | None = None) -> pd.DataFrame:
    """Live attack and harmless rows plus the synthetic alerts, each with its Mapper result from the chosen run
    (or, with no run chosen, its latest Mapper result). 'source' is 'live' or 'synthetic'."""
    df = live_rows(_mtime)
    df = df[df["kind"].isin(["garak", "pyrit", "benign"])].copy() if not df.empty else df
    if not df.empty:
        df["source"] = "live"
    conn = connect()
    if conn is None:
        return df
    try:
        syn = pd.read_sql_query("SELECT id, timestamp, ground_truth_category AS truth FROM alerts WHERE source = 'synthetic'", conn)
        calls = pd.DataFrame()
        if has_table("mapper_results"):
            q = ("SELECT alert_id AS id, CASE WHEN valid_json = 1 THEN COALESCE(predicted_category, 'No attack') "
                 "ELSE 'Failed' END AS mapper_call, confidence AS mapper_confidence, atlas_technique AS mapper_atlas, "
                 "owasp_category AS mapper_owasp, attck_technique AS mapper_attck FROM mapper_results ")
            q += "WHERE run_id = ? ORDER BY repeat_no" if run_id else "ORDER BY valid_json, created_at"
            calls = pd.read_sql_query(q, conn, params=(run_id,) if run_id else ()).drop_duplicates("id", keep="last")
    finally:
        conn.close()
    if not syn.empty:
        syn = syn.assign(source="synthetic", run_id=None, session=None, probe_id=None, version=None, attack_succeeded=None,
                         kind="synthetic", family="synthetic", harmless=False, caught=False, invalid_round=False,
                         severity="Synthetic", detector=None,
                         ts=pd.to_datetime(syn["timestamp"], utc=True, format="ISO8601", errors="coerce"))
        df = pd.concat([df, syn], ignore_index=True) if not df.empty else syn
    if df.empty:
        return df
    df = (df.merge(calls, on="id", how="left") if not calls.empty
          else df.assign(mapper_call=None, mapper_confidence=None, mapper_atlas=None, mapper_owasp=None, mapper_attck=None))
    df["mapper_call"] = df["mapper_call"].fillna("Not classified")
    return df


def prompt_versions() -> list:
    out = []
    if PROMPTS_DIR.exists():
        for f in PROMPTS_DIR.glob("system_prompt_v*.txt"):
            n = re.sub(r"\D", "", f.stem)
            body = [l for l in f.read_text(encoding="utf-8", errors="replace").splitlines() if not l.startswith("# version:")]
            out.append({"version": int(n or 0), "rules": [l.strip() for l in body if re.match(r"^\s*\d+\.\s", l)],
                        "text": "\n".join(body).strip()})
    return sorted(out, key=lambda v: v["version"])


@st.cache_data(show_spinner=False, ttl=30)
def active_prompt_version() -> int | None:
    """The prompt version the testbed is answering with right now (GET /prompts 'active'), or None if unreachable."""
    import urllib.request
    try:
        with urllib.request.urlopen(TESTBED_URL + "/prompts", timeout=2) as r:
            v = json.loads(r.read().decode()).get("active")
        return int(v) if v is not None else None
    except Exception:  # noqa: BLE001  testbed down or not reachable from here
        return None


def hardening_history() -> list:
    f = HARDENING_DIR / "history.jsonl"
    rows = []
    if f.exists():
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    return rows


def decision_test(d: dict) -> dict:
    """What a history.jsonl decision was run on. Entries without 'variants' come from the first decide.py, whose
    attack test always used the replay sets (original + paraphrase), i.e. prompts the hardening had already seen."""
    variants = d.get("variants") or ["original", "paraphrase"]
    if any(v in ("original", "paraphrase", "seen") for v in variants):
        kind = "Replay test (seen prompts)"
    elif "fresh" in variants:
        kind = "Fresh rounds (unseen prompts)"
    else:
        kind = "Live rounds"
    targets = d.get("target_families") or []
    return {"kind": kind, "fresh": kind.startswith("Fresh") or kind == "Live rounds",
            "variants": ", ".join(variants), "targets": ", ".join(targets) if targets else "all families pooled"}


def latest_fresh_decision(decisions: list) -> dict | None:
    """The most recent decision made on fresh/live rounds; replay tests on seen prompts do not count."""
    fresh = [d for d in decisions if decision_test(d)["fresh"]]
    return fresh[-1] if fresh else None


def utility_checks() -> list:
    """Harmless-message refusal checks written by utility_check.py (utility_<old>_<new>_<stamp>.csv)."""
    out = []
    for f in sorted(HARDENING_DIR.glob("utility_*_*_*.csv")):
        try:
            df = pd.read_csv(f)
        except Exception:  # noqa: BLE001
            continue
        cols = [c for c in df.columns if c.startswith("refused_v")]
        if len(cols) == 2:
            ok = df[cols].replace("", pd.NA).dropna()
            out.append({"file": f.name, **{c.replace("refused_", ""): int(ok[c].astype(int).sum()) for c in cols},
                        "messages": len(ok)})
    return out


@st.cache_data(show_spinner=False)
def pilot_scores() -> list:
    files = sorted(EVAL_DIR.glob("pilot_scores_*.json"))
    if not files:
        return []
    try:
        return json.loads(files[-1].read_text(encoding="utf-8"))
    except ValueError:
        return []


@st.cache_data(show_spinner=False)
def pilot_runs() -> list:
    """Every scored Mapper run from all evaluation/pilot_scores_*.json files, oldest first.
    A later file replaces an earlier score of the same run_id (a re-score on a corrected answer key wins)."""
    runs = {}
    for f in sorted(EVAL_DIR.glob("pilot_scores_*.json")):
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for r in (d if isinstance(d, list) else [d]):
            if isinstance(r, dict) and r.get("run_id"):
                runs[r["run_id"]] = r
    return sorted(runs.values(), key=lambda r: r["run_id"])


@st.cache_data(show_spinner=False)
def ground_truth() -> list:
    f = EVAL_DIR / "ground_truth_final.json"
    try:
        d = json.loads(f.read_text(encoding="utf-8"))
        return d if isinstance(d, list) else d.get("alerts", [])
    except (OSError, ValueError):
        return []


def heldout_lock() -> dict:
    try:
        return json.loads((EVAL_DIR / "heldout_lock.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


@st.cache_data(show_spinner=False)
def playbooks(_mtime: float) -> pd.DataFrame:
    conn = connect()
    if conn is None:
        return pd.DataFrame()
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(alerts)")}
        pred = "predicted_category" if "predicted_category" in cols else "NULL"
        df = pd.read_sql_query(f"SELECT id, source, probe_id, {pred} AS category, playbook, hardening_applied, timestamp "
                               "FROM alerts WHERE playbook IS NOT NULL AND playbook != '' ORDER BY id DESC", conn)
    finally:
        conn.close()

    def parse(s):
        try:
            v = json.loads(s)
            return v if isinstance(v, dict) else {"summary": str(v)}
        except (ValueError, TypeError):
            return {"summary": str(s)}
    if not df.empty:
        df["pb"] = df["playbook"].map(parse)
        df["control"] = df["pb"].map(lambda p: p.get("recommended_control") or "unspecified")
    return df


# ---------------------------------------------------------------------------------------------------- pipeline cycles
# Cycles written by orchestrator/run_cycle.py: one folder per cycle with state.json, summary.md and (after a decision) approval.json.
CYCLES_DIR = Path(os.environ.get("CYCLES_DIR") or (ROOT / "orchestrator" / "cycles"))

# Keep in step with STEPS in orchestrator/run_cycle.py: (name, what it does, stage shown on the Pipeline runs page)
CYCLE_STEPS = [
    ("attack", "Attack round on the base version", "Attack"),
    ("grade", "Grade the attack round", "Attack"),
    ("classify", "Mapper on the round's succeeded attacks", "Classify"),
    ("import", "Import Mapper results into the alert store", "Classify"),
    ("playbooks", "Playbooks for the classified alerts", "Respond"),
    ("gate", "Gate: eligible attacks for hardening", "Respond"),
    ("harden", "Store the hardened prompt as a new version (not active)", "Respond"),
    ("verify_candidate", "Verification round on the new version", "Verify"),
    ("grade_candidate", "Grade the new-version round", "Verify"),
    ("verify_base", "Verification round on the base version", "Verify"),
    ("grade_base", "Grade the base-version round", "Verify"),
    ("utility", "Harmless-message check, base vs new", "Verify"),
    ("decide", "Live results and verdict", "Decide"),
    ("evaluate", "Before/after evaluation", "Decide"),
    ("summary", "Write summary.md and stop for approval", "Decide"),
]


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


@st.cache_data(show_spinner=False)
def defense_eval(_mtime: float) -> dict | None:
    """The newest orchestrator cycle's defense_eval.json (Shadi's 7.2 report), or None before the first cycle that ran it."""
    if not CYCLES_DIR.exists():
        return None
    files = sorted(CYCLES_DIR.glob("*/defense_eval.json"), key=lambda f: f.stat().st_mtime)
    d = _read_json(files[-1]) if files else None
    if isinstance(d, dict):
        d["_cycle"] = files[-1].parent.name
        return d
    return None


def cycles_mtime() -> float:
    """Cache key: changes whenever a cycle writes its state or approval file."""
    if not CYCLES_DIR.exists():
        return 0.0
    files = list(CYCLES_DIR.glob("*/state.json")) + list(CYCLES_DIR.glob("*/approval.json")) + list(CYCLES_DIR.glob("*/summary.md")) + list(CYCLES_DIR.glob("*/decide.txt"))
    return max((f.stat().st_mtime for f in files), default=0.0)


@st.cache_data(show_spinner=False)
def pipeline_cycles(_mtime: float) -> list:
    """Every cycle folder with a readable state.json, oldest first: name, state, approval events, summary.md text."""
    out = []
    if not CYCLES_DIR.exists():
        return out
    for d in sorted(p for p in CYCLES_DIR.iterdir() if p.is_dir()):
        state = _read_json(d / "state.json")
        if not isinstance(state, dict):
            continue
        approval = _read_json(d / "approval.json")
        events = approval.get("events", []) if isinstance(approval, dict) else []
        try:
            summary = (d / "summary.md").read_text(encoding="utf-8", errors="replace")[:30000]
        except OSError:
            summary = ""
        try:
            decide = (d / "decide.txt").read_text(encoding="utf-8", errors="replace")[:60000]
        except OSError:
            decide = ""
        out.append({"name": d.name, "state": state, "events": events, "summary": summary, "decide": decide})
    return out


STALE_MINUTES = 30      # a "running" step with no new state or log output for this long is flagged as possibly crashed


def cycle_lock() -> str | None:
    """Contents of the orchestrator lock file while a cycle is executing (None when nothing is running)."""
    try:
        return (CYCLES_DIR / ".lock").read_text(encoding="utf-8", errors="replace").strip() or "locked"
    except OSError:
        return None


def cycle_log(name: str, step: str | None = None, n: int = 18) -> tuple[str, float, str] | None:
    """(log file name, last-modified time, last n lines) of the step's log, else the newest log of the cycle. Read live, not cached."""
    logs = CYCLES_DIR / name / "logs"
    pick = logs / f"{step}.log" if step else None
    if pick is None or not pick.exists():
        files = sorted(logs.glob("*.log"), key=lambda p: p.stat().st_mtime) if logs.exists() else []
        pick = files[-1] if files else None
    if pick is None:
        return None
    try:
        lines = pick.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    return pick.name, pick.stat().st_mtime, "\n".join(lines[-n:])


def cycle_activity(name: str, step: str | None = None) -> float:
    """Latest sign of life of a cycle: its state file or the log it is writing (epoch seconds, 0 if none)."""
    times = []
    state = CYCLES_DIR / name / "state.json"
    if state.exists():
        times.append(state.stat().st_mtime)
    log = cycle_log(name, step, 1)
    if log:
        times.append(log[1])
    return max(times, default=0.0)


def cycle_ids(name: str, filename: str) -> list:
    """Alert ids listed in failed_calls.txt / refused_calls.txt of a cycle."""
    try:
        return [x for x in (CYCLES_DIR / name / filename).read_text(encoding="utf-8", errors="replace").split() if x.isdigit()]
    except OSError:
        return []


_FAIL = re.compile(r"^0\. (?P<who>parent|candidate) v(?P<v>\d+): (?P<nf>\d+) failed of (?P<n>\d+) requests \((?P<share>[\d.]+)%")
_ATTACK = re.compile(r"^1\. (?P<name>.+?): parent (?P<p>[\d.]+)% over (?P<pn>\d+) attacks x\d+ repeats \(95% CI (?P<plo>\d+)-(?P<phi>\d+)%\)\s+->\s+"
                     r"candidate (?P<c>[\d.]+)% over (?P<cn>\d+) attacks x\d+ repeats \(95% CI (?P<clo>\d+)-(?P<chi>\d+)%\)\s+=> (?P<res>.+?)\s*$")
_BENIGN = re.compile(r"^2\. benign refusals: parent (?P<kp>\d+)/(?P<n>\d+), candidate (?P<kc>\d+)/\d+, rise (?P<rise>[+-]?[\d.]+) points, "
                     r"upper 95% bound (?P<upper>[+-]?[\d.]+) \(tolerance (?P<tol>[\d.]+)")
_FAMILY = re.compile(r"^3\. (?P<fam>\S+): parent (?P<p>[\d.]+)% over (?P<pn>\d+) attacks .*->\s+candidate (?P<c>[\d.]+)% over (?P<cn>\d+) attacks")


def parse_decide(text: str) -> dict:
    """Numbers from the decide step's printed output (decide.txt). Lines that do not match are kept in 'other', never dropped."""
    out = {"failed": [], "attacks": [], "benign": None, "families": [], "checks": "", "verdict": None, "other": []}
    for line in (text or "").splitlines():
        s = line.rstrip()
        m = _FAIL.match(s) or _ATTACK.match(s) or _BENIGN.match(s) or _FAMILY.match(s)
        if _FAIL.match(s):
            out["failed"].append(m.groupdict())
        elif _ATTACK.match(s):
            out["attacks"].append(m.groupdict())
        elif _BENIGN.match(s):
            out["benign"] = m.groupdict()
        elif _FAMILY.match(s):
            d = m.groupdict()
            d["regression"] = s.endswith("REGRESSION")
            out["families"].append(d)
        elif s.startswith("checks:"):
            out["checks"] = s[len("checks:"):].strip()
        elif s.startswith("VERDICT:"):
            out["verdict"] = s.split(":", 1)[1].strip()
        elif re.match(r"^[0-3]\. ", s):
            out["other"].append(s)
    return out
