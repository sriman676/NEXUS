"""Page 3 — Alerts & Anomalies. Live table + per-feature contribution + TP/FP verdict buttons."""
from __future__ import annotations

import pathlib
import sys

_root = pathlib.Path(__file__).resolve()
while _root.parent != _root and not (_root / "main.py").exists():
    _root = _root.parent
sys.path.insert(0, str(_root))

import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from dashboard.config import (BG, LEVEL_COLOR, TEXT, THREAT, api_get, api_post,  # noqa: E402
                              page_header, pill, sidebar)

page_header("Alerts & Anomalies", "Behaviour that broke the learned normal")
sidebar()

level = st.selectbox("Filter by level", ["(all)", "MEDIUM", "HIGH", "CRITICAL"])
params = {"limit": 100}
if level != "(all)":
    params["risk_level"] = level
alerts = api_get("/api/alerts", params) or []
if not alerts:
    st.info("No alerts yet — go to Overview and press ▶ Replay Attack.")
    st.stop()

st.dataframe(
    [{"time": a["ts"], "identity": a["identity_id"], "score": round(a["anomaly_score"], 3),
      "level": a["risk_level"],
      "top signal": a["top_features"][0][0] if a["top_features"] else "—"} for a in alerts],
    use_container_width=True, hide_index=True)

sel = st.selectbox("Inspect alert", [a["event_id"] for a in alerts],
                   format_func=lambda e: next(a["identity_id"] + " · " + a["ts"]
                                              for a in alerts if a["event_id"] == e))
a = next(x for x in alerts if x["event_id"] == sel)
st.markdown(f"### {pill(a['risk_level'], LEVEL_COLOR[a['risk_level']])} "
            f"{a['identity_id']} · score {a['anomaly_score']:.3f}", unsafe_allow_html=True)

feats = a["top_features"]
if feats:
    fig = go.Figure(go.Bar(x=[f[1] for f in feats], y=[f[0] for f in feats], orientation="h",
                           marker=dict(color=THREAT)))
    fig.update_layout(paper_bgcolor=BG, plot_bgcolor=BG, font=dict(color=TEXT), height=260,
                      margin=dict(l=10, r=10, t=10, b=10), title="Per-feature contribution (z-score)")
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

st.markdown("#### Analyst verdict")
b1, b2, _ = st.columns([1, 1, 4])
if b1.button("✅ True positive"):
    r = api_post(f"/api/feedback/alert/{sel}", {"verdict": "TP", "operator_id": "analyst"})
    st.toast("Feedback recorded (EVOLVE loop wires this in P9)" if not r else "Recorded", icon="✅")
if b2.button("❌ False positive"):
    api_post(f"/api/feedback/alert/{sel}", {"verdict": "FP", "operator_id": "analyst"})
    st.toast("Feedback recorded (EVOLVE loop wires this in P9)", icon="🗑️")
