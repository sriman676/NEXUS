"""Page 4 — Attribution. Kill-chain tracker + cited technique cards (CONFIRM/REJECT) + ATT&CK heatmap."""
from __future__ import annotations

import pathlib
import sys

_root = pathlib.Path(__file__).resolve()
while _root.parent != _root and not (_root / "main.py").exists():
    _root = _root.parent
sys.path.insert(0, str(_root))

import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from dashboard.config import (ACCENT, BG, MUTED, TEXT, THREAT, WARN, api_get, api_post,  # noqa: E402
                              page_header, pill, sidebar)

page_header("Attribution", "Naming the attacker's techniques — with citations, never guesses")
sidebar()

feed = api_get("/api/attribution/feed", {"limit": 20}) or []
campaigns = api_get("/api/attribution/active-campaigns") or []
heat = api_get("/api/attribution/attack-map") or {"techniques": []}

if not feed:
    st.info("No attributions yet — go to Overview and press ▶ Replay Attack.")
    st.stop()

# ---- kill-chain stage tracker ----
st.markdown("#### Kill chain")
stages = ["Initial Access", "Credential Access", "Privilege Escalation", "Lateral Movement",
          "Collection", "Exfiltration"]
seen = {a["kill_chain_stage"] for a in feed}
cols = st.columns(len(stages))
for i, sname in enumerate(stages):
    hit = sname in seen
    cols[i].markdown(
        f"<div style='text-align:center;color:{THREAT if hit else MUTED};font-weight:700'>"
        f"{'🔴' if hit else '○'}<br>{sname}</div>", unsafe_allow_html=True)

# ---- technique cards with citations + CONFIRM/REJECT ----
st.markdown("#### Attributed techniques (cited to retrieved ATT&CK chunks)")
latest = feed[0]
# EVOLVE E5: a citation prefixed "incident:" means institutional memory matched a past case
_past = [c for c in (latest.get("citations") or []) if str(c).startswith("incident:")]
if _past:
    st.markdown("### " + pill("🧠 similar past incident recalled", WARN) +
                f" <span style='color:{MUTED}'>{', '.join(_past)} — attributed faster from memory</span>",
                unsafe_allow_html=True)
for t in latest["ttp_cluster"]:
    with st.container():
        st.markdown(
            f"<div class='nx-card'>{pill(t['id'], ACCENT)} <b>{t.get('name', t['id'])}</b> "
            f"· confidence {t.get('confidence', 0):.2f}<br>"
            f"<span style='color:{MUTED}'>citations: {', '.join(latest.get('citations', []) or ['—'])}"
            f" · stage: {latest['kill_chain_stage']}</span></div>", unsafe_allow_html=True)
c1, c2, _ = st.columns([1, 1, 4])
if c1.button("✅ Confirm attribution"):
    api_post(f"/api/feedback/attribution/{latest['id']}", {"verdict": "CONFIRM", "operator_id": "analyst"})
    st.toast("Confirmed — nudges CARW weights + writes institutional memory next cycle", icon="✅")
if c2.button("❌ Reject"):
    api_post(f"/api/feedback/attribution/{latest['id']}", {"verdict": "REJECT", "operator_id": "analyst"})
    st.toast("Rejected — reverses the CARW weight nudge next cycle", icon="🗑️")

if latest.get("predicted_next_ttps"):
    st.markdown(f"### 🔮 Predicted next move: {pill(', '.join(latest['predicted_next_ttps']), WARN)}",
                unsafe_allow_html=True)

# ---- ATT&CK frequency heatmap ----
techs = heat["techniques"]
if techs:
    st.markdown("#### ATT&CK technique frequency")
    fig = go.Figure(go.Bar(x=[t["id"] for t in techs], y=[t["count"] for t in techs],
                           marker=dict(color=[t["count"] for t in techs], colorscale="Reds")))
    fig.update_layout(paper_bgcolor=BG, plot_bgcolor=BG, font=dict(color=TEXT), height=280,
                      margin=dict(l=10, r=10, t=10, b=10))
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

# ---- active campaigns ----
if campaigns:
    st.markdown("#### Active campaigns")
    for c in campaigns:
        st.markdown(f"{pill(c['weight_profile'], THREAT)} **{c['campaign_id']}** — targets: "
                    f"{', '.join(c['targeted_identities'])}", unsafe_allow_html=True)
