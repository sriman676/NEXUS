"""Page 1 — Overview (demo starts here). Live pipeline flow + KPIs + ▶ Replay Attack."""
from __future__ import annotations

import pathlib
import sys

_root = pathlib.Path(__file__).resolve()
while _root.parent != _root and not (_root / "main.py").exists():
    _root = _root.parent
sys.path.insert(0, str(_root))

import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from dashboard.components.flow import pipeline_flow_figure  # noqa: E402
from dashboard.config import (BG, LEVEL_COLOR, MUTED, THREAT, TEXT, api_get, api_post,  # noqa: E402
                              page_header, pill, sidebar)

page_header("Overview", "One glance: what NEXUS is doing right now")
sidebar()

identities = api_get("/api/identities", {"threshold": 0.0}) or []
alerts = api_get("/api/alerts", {"limit": 200}) or []
pending = api_get("/api/response/pending") or []
attrib = api_get("/api/attribution/feed", {"limit": 100}) or []
vulns = api_get("/api/vulns/queue") or []
audit = api_get("/api/audit", {"limit": 1}) or {}
resp_m = api_get("/api/response/metrics") or {}
campaigns = api_get("/api/attribution/active-campaigns") or []
metrics = api_get("/api/metrics") or {}

profile = campaigns[0]["weight_profile"] if campaigns else "NORMAL"

# ---- replay button (THE demo trigger) ----
c1, c2 = st.columns([1, 3])
with c1:
    if st.button("▶ Replay Attack", use_container_width=True):
        res = api_post("/api/simulate/attack")
        if res:
            st.toast(f"SILENT VAULT replayed → {res.get('triggered_risk_level')} "
                     f"({res.get('scenario_id')})", icon="🚨")
            st.rerun()
with c2:
    if profile == "CAMPAIGN_ACTIVE":
        st.markdown(f"### {pill('🔴 CAMPAIGN ACTIVE', THREAT)} — HIDRA has shifted risk weights "
                    "toward privilege & lateral reach", unsafe_allow_html=True)

# ---- KPI row ----
mttd = metrics.get("mttd_seconds") or metrics.get("MTTD") or "—"
k1, k2, k3, k4 = st.columns(4)
k1.metric("Identities monitored", len(identities))
k2.metric("Active alerts", len(alerts))
k3.metric("Mean time to detect", f"{mttd}s" if mttd != "—" else "—")
k4.metric("Pending approvals", len(pending))

# ---- live detection config (data-driven: re-read every refresh, never hardcoded) ----
evolve = api_get("/api/evolve/status") or {}
drift = evolve.get("drift_summary", {}) if isinstance(evolve, dict) else {}
if drift:
    thr = drift.get("thresholds", {})
    base = drift.get("base_threshold", 0.65)
    tuned = {c: v for c, v in thr.items() if abs(v - base) > 1e-6}
    wdrift = {d: v for d, v in (drift.get("weight_drift") or {}).items() if abs(v) > 1e-6}
    cfg = (f"config **v{evolve.get('current_config_version', 0)}** · "
           f"cycles {evolve.get('cycle_count', 0)} · base threshold {base:.2f}")
    if tuned:
        cfg += " · tuned: " + ", ".join(f"{c}={v:.2f}" for c, v in tuned.items())
    if wdrift:
        cfg += " · CARW drift: " + ", ".join(f"{d}{v:+.2f}" for d, v in wdrift.items())
    badge = pill("● EVOLVED", THREAT) if (tuned or wdrift) else pill("● baseline", MUTED)
    st.markdown(f"{badge} <span style='color:{MUTED}'>{cfg}</span>", unsafe_allow_html=True)

# ---- live pipeline flow ----
st.markdown("#### Live pipeline — data flows left → right; stations light up as the attack runs")
stats = {"logs": len(alerts), "hidra": len(identities), "anom": len(alerts),
         "attrib": len(attrib), "resp": resp_m.get("autonomous_actions", 0),
         "audit": audit.get("length", 0), "vuln": len(vulns), "approve": len(pending),
         "twin": 0, "profile": profile}
st.plotly_chart(pipeline_flow_figure(stats), use_container_width=True,
                config={"displayModeBar": False})

# ---- risk-tier donut ----
counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
for r in identities:
    counts[r["risk_level"]] = counts.get(r["risk_level"], 0) + 1
d1, d2 = st.columns([1, 1])
with d1:
    st.markdown("#### Risk tiers")
    fig = go.Figure(go.Pie(labels=list(counts), values=list(counts.values()), hole=0.62,
                           marker=dict(colors=[LEVEL_COLOR[k] for k in counts]),
                           textinfo="value"))
    fig.update_layout(paper_bgcolor=BG, plot_bgcolor=BG, font=dict(color=TEXT),
                      height=320, margin=dict(l=10, r=10, t=10, b=10), showlegend=True)
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
with d2:
    st.markdown("#### Highest-risk identities")
    top = sorted(identities, key=lambda r: r["composite_score"], reverse=True)[:6]
    if not top:
        st.info("No identities scored yet — press ▶ Replay Attack.")
    for r in top:
        st.markdown(f"{pill(r['risk_level'], LEVEL_COLOR[r['risk_level']])} "
                    f"**{r['identity_id']}** · score {r['composite_score']:.2f} · "
                    f"blast {r['blast_radius']}", unsafe_allow_html=True)

# ---- benchmark card (every number FROM eval/run_benchmarks.py → metrics.json; nothing hand-typed) ----
st.markdown("#### Benchmarks")
if not metrics.get("available", "detection" in metrics):
    st.info("Run `python eval/run_benchmarks.py` to populate measured metrics.")
else:
    det = metrics.get("detection", {})
    base = (metrics.get("baseline") or {}).get("detection", {})
    attr = metrics.get("attribution", {})
    mt = metrics.get("mttd", {})
    ad = metrics.get("audit", {})
    b1, b2, b3, b4 = st.columns(4)
    b1.metric("Detection precision", f"{det.get('precision', 0):.2f}",
              delta=f"{det.get('precision', 0) - base.get('precision', 0):+.2f} vs baseline")
    b2.metric("Recall", f"{det.get('recall', 0):.2f}",
              delta=f"{det.get('recall', 0) - base.get('recall', 0):+.2f} vs baseline")
    b3.metric("Median MTTD (sim)", f"{mt.get('median_s', '—')}s")
    b4.metric("Attribution acc.", f"{attr.get('accuracy', 0):.2f}")
    ev = metrics.get("evolution")
    if ev:
        st.markdown(
            f"<div class='nx-card'>{pill('A/B self-evolution', THREAT)} "
            f"false positives {ev.get('fp_before')}→{ev.get('fp_after')} · "
            f"attribution confidence {ev.get('attribution_conf_before')}→{ev.get('attribution_conf_after')} "
            f"after {ev.get('cycles')} bounded cycle(s)</div>", unsafe_allow_html=True)
    st.caption(f"chain verified: {ad.get('chain_verified')} · "
               f"generated {metrics.get('generated_at', '—')} · git {metrics.get('git_sha', '—')} "
               "— provenance for every number")
