"""Page 7 — Evolution (docs/EVOLVE.md §5). The self-evolving loop, made visible and safe:
live config version, threshold drift vs immutable bounds, CARW weight drift vs ±cap band,
the audited event timeline, and one-click Run / Freeze / Rollback. Fully data-driven — every
number is re-read from /api/evolve/* each refresh, so the A/B beat changes the UI with no code change.
"""
from __future__ import annotations

import pathlib
import sys

_root = pathlib.Path(__file__).resolve()
while _root.parent != _root and not (_root / "main.py").exists():
    _root = _root.parent
sys.path.insert(0, str(_root))

import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from dashboard.config import (ACCENT, BG, MUTED, SAFE, TEXT, THREAT, WARN, api_get,  # noqa: E402
                              api_post, page_header, pill, sidebar)

page_header("Evolution", "How NEXUS learns from every incident — bounded, audited, reversible")
sidebar()

status = api_get("/api/evolve/status")
if not isinstance(status, dict) or "enabled" not in status:
    st.error("EVOLVE endpoints unreachable — is the API running?")
    st.stop()

drift = status.get("drift_summary", {})
enabled = status.get("enabled", False)

# ---- status strip ----
st.markdown("### EVOLVE loop: " +
            (pill("● ACTIVE", SAFE) if enabled else pill("⏸ FROZEN", WARN)),
            unsafe_allow_html=True)
s1, s2, s3 = st.columns(3)
s1.metric("Cycles run", status.get("cycle_count", 0))
s2.metric("Config version", status.get("current_config_version", 0))
s3.metric("Enabled", str(enabled))

# ---- controls ----
b1, b2, b3, b4 = st.columns([1, 1, 1, 2])
if b1.button("▶ Run cycle", use_container_width=True):
    res = api_post("/api/evolve/cycle")
    st.toast(f"Cycle done → config v{res.get('config_version')} "
             f"({len(res.get('changes', []))} changes)", icon="🧬")
    st.rerun()
if b2.button("⏸ Freeze" if enabled else "▶ Unfreeze", use_container_width=True):
    api_post("/api/evolve/unfreeze" if not enabled else "/api/evolve/freeze")
    st.rerun()
with b3:
    ver = st.number_input("version", min_value=0, step=1, label_visibility="collapsed",
                          value=int(status.get("current_config_version", 0)))
if b4.button(f"↩ Rollback to v{int(ver)}"):
    api_post(f"/api/evolve/rollback/{int(ver)}")
    st.toast(f"Rolled back to v{int(ver)}", icon="↩")
    st.rerun()

st.caption("The blast-radius safety gate is **excluded** from adaptation — it never evolves (by design).")

# ---- threshold drift vs immutable bounds ----
lo, hi = drift.get("threshold_bounds", [0.50, 0.80])
base = drift.get("base_threshold", 0.65)
thr = drift.get("thresholds", {})
col1, col2 = st.columns(2)
with col1:
    st.markdown("#### Anomaly threshold per cohort")
    cohorts = list(thr) or ["(none)"]
    vals = [thr.get(c, base) for c in cohorts]
    colors = [THREAT if abs(v - base) > 1e-6 else ACCENT for v in vals]
    fig = go.Figure(go.Bar(x=cohorts, y=vals, marker=dict(color=colors),
                           text=[f"{v:.2f}" for v in vals], textposition="outside"))
    for y, lbl, col in [(lo, f"min {lo}", MUTED), (hi, f"max {hi}", MUTED), (base, "base", WARN)]:
        fig.add_hline(y=y, line_dash="dot", line_color=col, annotation_text=lbl,
                      annotation_font_color=col)
    fig.update_layout(paper_bgcolor=BG, plot_bgcolor=BG, font=dict(color=TEXT), height=320,
                      margin=dict(l=10, r=10, t=10, b=10), yaxis=dict(range=[lo - 0.05, hi + 0.05]))
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

# ---- CARW weight drift vs ±cap band ----
with col2:
    st.markdown("#### CARW weight drift (vs base, ±cap band)")
    cap = drift.get("weight_cap", 0.05)
    wd = drift.get("weight_drift", {})
    dims = list(wd) or list(drift.get("base_weights", {}))
    dvals = [wd.get(d, 0.0) for d in dims]
    fig2 = go.Figure(go.Bar(x=dvals, y=dims, orientation="h",
                            marker=dict(color=[THREAT if v > 0 else (SAFE if v < 0 else MUTED)
                                               for v in dvals]),
                            text=[f"{v:+.02f}" for v in dvals], textposition="outside"))
    fig2.add_vline(x=cap, line_dash="dot", line_color=MUTED, annotation_text=f"+{cap}")
    fig2.add_vline(x=-cap, line_dash="dot", line_color=MUTED, annotation_text=f"-{cap}")
    fig2.add_vrect(x0=-cap, x1=cap, fillcolor=ACCENT, opacity=0.06, line_width=0)
    fig2.update_layout(paper_bgcolor=BG, plot_bgcolor=BG, font=dict(color=TEXT), height=320,
                       margin=dict(l=10, r=10, t=10, b=10),
                       xaxis=dict(range=[-cap * 1.6, cap * 1.6]))
    st.plotly_chart(fig2, use_container_width=True, config={"displayModeBar": False})

# ---- active (renormalised) weights the detector is using right now ----
aw = drift.get("active_weights", {})
if aw:
    st.markdown("#### Active detection weights right now (renormalised to 1.0)")
    st.markdown(" · ".join(f"{pill(d, ACCENT)} {v:.2f}" for d, v in aw.items()), unsafe_allow_html=True)

# ---- audited evolution timeline ----
st.markdown("#### Evolution timeline (every change is a hash-chained audit entry)")
log = api_get("/api/evolve/log", {"limit": 50})
log = log if isinstance(log, list) else []
if not log:
    st.info("No adaptations yet. Mark alerts TP/FP and confirm an attribution, then press ▶ Run cycle.")
_MECH = {"E1": ("threshold tuner", ACCENT), "E2": ("CARW weight nudge", WARN),
         "E3": ("baseline refresh", SAFE), "E4": ("playbook efficacy", "#B98CFF"),
         "E5": ("institutional memory", THREAT)}
for e in log:
    name, color = _MECH.get(e["mechanism"], (e["mechanism"], MUTED))
    with st.expander(f"{e['mechanism']} · {name} · {e['parameter']} · config v{e['config_version']}"):
        st.markdown(f"{pill(e['mechanism'], color)} {name}", unsafe_allow_html=True)
        c1, c2 = st.columns(2)
        c1.markdown("**before**"); c1.write(e["before"])
        c2.markdown("**after**"); c2.write(e["after"])
        st.caption(f"evidence: {', '.join(e.get('evidence_ids', []) or ['—'])} · {e['ts']}")
