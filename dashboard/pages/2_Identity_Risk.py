"""Page 2 — Identity Risk. Sortable table + CARW breakdown + 14-feature view + graph neighborhood."""
from __future__ import annotations

import pathlib
import sys

_root = pathlib.Path(__file__).resolve()
while _root.parent != _root and not (_root / "main.py").exists():
    _root = _root.parent
sys.path.insert(0, str(_root))

import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from dashboard.components.graph import network_figure  # noqa: E402
from dashboard.config import (BG, LEVEL_COLOR, SAFE, TEXT, THREAT, WARN, api_get,  # noqa: E402
                              page_header, sidebar)

page_header("Identity Risk", "Who is dangerous — and why")
sidebar()

rows = api_get("/api/identities", {"threshold": 0.0}) or []
if not rows:
    st.info("No identities scored yet — go to Overview and press ▶ Replay Attack.")
    st.stop()

total = len(rows)
high = sum(1 for r in rows if r["risk_level"] == "HIGH")
crit = sum(1 for r in rows if r["risk_level"] == "CRITICAL")
m1, m2, m3 = st.columns(3)
m1.metric("Total", total); m2.metric("HIGH", high); m3.metric("CRITICAL", crit)

rows = sorted(rows, key=lambda r: r["composite_score"], reverse=True)
st.dataframe(
    [{"identity": r["identity_id"], "score": round(r["composite_score"], 3),
      "level": r["risk_level"], "blast_radius": r["blast_radius"],
      "action": r["recommended_action"]} for r in rows],
    use_container_width=True, hide_index=True)

ids = [r["identity_id"] for r in rows]
sel = st.selectbox("Drill down", ids)
chosen = next(r for r in rows if r["identity_id"] == sel)


def _bar_color(v: float) -> str:
    return THREAT if v > 0.7 else (WARN if v > 0.4 else SAFE)


left, right = st.columns(2)
with left:
    st.markdown("#### CARW risk breakdown (score × active weight)")
    bd = chosen["dimension_breakdown"]
    w = chosen["active_weights"]
    dims = list(bd)
    fig = go.Figure(go.Bar(x=[bd[d] for d in dims], y=dims, orientation="h",
                           marker=dict(color=[_bar_color(bd[d]) for d in dims]),
                           text=[f"{bd[d]:.2f} × w{w.get(d, 0):.2f}" for d in dims],
                           textposition="auto"))
    fig.update_layout(paper_bgcolor=BG, plot_bgcolor=BG, font=dict(color=TEXT),
                      height=300, margin=dict(l=10, r=10, t=10, b=10),
                      xaxis=dict(range=[0, 1]))
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

    hist = api_get(f"/api/identities/{sel}/history") or []
    if hist:
        st.markdown("#### Risk timeline")
        st.line_chart({"risk": [h["risk_score"] for h in hist]})

with right:
    st.markdown("#### Access neighborhood")
    gdata = api_get(f"/api/identities/{sel}/graph", {"depth": 2}) or {"nodes": [], "edges": []}
    at_risk = {sel} if chosen["composite_score"] >= 0.65 else set()
    st.plotly_chart(network_figure(gdata, at_risk=at_risk, title=f"{sel} — depth 2"),
                    use_container_width=True, config={"displayModeBar": False})
