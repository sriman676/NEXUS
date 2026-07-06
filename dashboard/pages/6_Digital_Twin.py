"""Page 6 — Digital Twin. What-if attack simulation on a graph COPY + before/after money shot."""
from __future__ import annotations

import json
import pathlib
import sys

_root = pathlib.Path(__file__).resolve()
while _root.parent != _root and not (_root / "main.py").exists():
    _root = _root.parent
sys.path.insert(0, str(_root))

import streamlit as st  # noqa: E402

from dashboard.components.graph import network_figure  # noqa: E402
from dashboard.config import GOLD, MUTED, SAFE, TEXT, THREAT, api_get, api_post, page_header, pill, sidebar  # noqa: E402

page_header("Digital Twin", "Simulate an attack safely — see which control protects the crown jewels")
sidebar()

gdata = api_get("/api/twin/graph") or {"nodes": [], "edges": []}
ids = sorted(n["id"] for n in gdata.get("nodes", [])
             if n.get("node_type") in ("user", "service_account"))
assets = sorted(n["id"] for n in gdata.get("nodes", []) if n.get("node_type") == "asset")

left, right = st.columns([1, 2])
with left:
    st.markdown("#### Scenario")
    attack = st.selectbox("Attack type", ["data_exfil", "lateral_movement", "privilege_escalation",
                                          "ransomware"])
    entry = st.selectbox("Entry identity", ids, index=ids.index("svc_backup") if "svc_backup" in ids else 0)
    target = st.selectbox("Target asset", ["(auto)"] + assets)
    disable = st.selectbox("Control change — disable", ["(none)"] + ids + assets,
                           index=(["(none)"] + ids + assets).index("dev_backup")
                           if "dev_backup" in ids + assets else 0)
    run = st.button("▶ Run simulation", use_container_width=True)

if run:
    req = {"attack_type": attack, "entry_identity": entry}
    if target != "(auto)":
        req["target_asset"] = target
    if disable != "(none)":
        req["control_change"] = {"disable": disable}
    posted = api_post("/api/twin/simulate", req)
    sim = api_get(f"/api/twin/simulate/{posted['simulation_id']}") if posted else {}
    st.session_state["twin_sim"] = sim

sim = st.session_state.get("twin_sim")
with right:
    compromised = set(sim["compromised_identities"]) if sim else set()
    path = sim["traversal_path"] if sim else []
    st.plotly_chart(network_figure(gdata, compromised=compromised, path_edges=path,
                                   title="Identity graph (twin copy)"),
                    use_container_width=True, config={"displayModeBar": False})

if sim:
    tier = sim["impact_tier"]
    tier_c = {"CATASTROPHIC": "#FF1461", "HIGH": THREAT, "MEDIUM": "#FFB020"}.get(tier, SAFE)
    st.markdown(f"### Impact: {pill(tier, tier_c)} · crown jewels reached: "
                f"{pill(', '.join(sim['crown_jewels_reached']) or 'none', GOLD)}",
                unsafe_allow_html=True)
    for rec in sim.get("defensive_recommendations", []):
        st.success("🛡️ " + rec)
    st.markdown(f"**Breaking playbooks:** {', '.join(sim.get('breaking_playbooks', []))}")
    st.markdown(f"<span style='color:{MUTED}'>{sim.get('narrative', '')}</span>", unsafe_allow_html=True)
    with st.expander("Full report (export JSON)"):
        st.json(sim)
        st.download_button("⬇ Download JSON", json.dumps(sim, indent=2),
                           file_name=f"{sim['scenario_id']}.json")
else:
    st.info("Configure a scenario on the left and press ▶ Run. Try entry **svc_backup**, "
            "disable **dev_backup** — watch EXAM_DB become unreachable.")
