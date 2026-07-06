"""Page 5 — Response & Audit (auditability money page). Approvals + autonomous log + audit badge."""
from __future__ import annotations

import pathlib
import sys

_root = pathlib.Path(__file__).resolve()
while _root.parent != _root and not (_root / "main.py").exists():
    _root = _root.parent
sys.path.insert(0, str(_root))

import streamlit as st  # noqa: E402

from dashboard.config import (ACCENT, MUTED, SAFE, TEXT, THREAT, WARN, api_get, api_post,  # noqa: E402
                              page_header, pill, sidebar)

page_header("Response & Audit", "Every action gated by blast radius — and provable")
sidebar()

# ---- pending approvals ----
st.markdown("#### Pending approvals")
pending = api_get("/api/response/pending", {"status": "OPEN"}) or []
if not pending:
    st.success("No approvals waiting. Autonomous containment handled the low-blast threats.")
for item in pending:
    with st.container():
        st.markdown(
            f"<div class='nx-card'>{pill('OPEN', WARN)} <b>{item['identity_id']}</b> · "
            f"score {item.get('risk_score', 0):.2f} · blast {item.get('blast_radius')} · "
            f"recommend <b>{item.get('recommended_playbook')}</b><br>"
            f"<span style='color:{MUTED}'>TTPs: {', '.join(item.get('ttp_cluster', []) or ['—'])}"
            f"</span></div>", unsafe_allow_html=True)
        a, d, _ = st.columns([1, 1, 4])
        if a.button("✅ Approve & Execute", key=f"a_{item['escalation_id']}"):
            res = api_post(f"/api/response/{item['escalation_id']}/approve", {"operator_id": "soc_lead"})
            if res:
                st.toast(f"Executed {res.get('playbook')} → {res.get('outcome')}", icon="✅")
                st.rerun()
        if d.button("❌ Reject", key=f"d_{item['escalation_id']}"):
            api_post(f"/api/response/{item['escalation_id']}/deny",
                     {"operator_id": "soc_lead", "reason": "false positive"})
            st.rerun()

# ---- metrics strip ----
m = api_get("/api/response/metrics") or {}
c1, c2, c3, c4 = st.columns(4)
c1.metric("Incidents", m.get("total_incidents", 0))
c2.metric("Autonomous actions", m.get("autonomous_actions", 0))
c3.metric("Automation rate", f"{m.get('automation_rate', 0) * 100:.0f}%")
c4.metric("Playbook success", f"{m.get('playbook_success_rate', 0) * 100:.0f}%")

# ---- audit chain badge (money) ----
audit = api_get("/api/audit", {"limit": 100}) or {"verified": False, "length": 0, "entries": []}
verified = audit.get("verified")
st.markdown(f"### Audit chain: " + (pill("VERIFIED ✅", SAFE) if verified else pill("TAMPERED ✗", THREAT))
            + f"  <span style='color:{MUTED}'>({audit.get('length', 0)} hash-chained steps)</span>",
            unsafe_allow_html=True)

st.markdown("#### Autonomous action log")
entries = audit.get("entries", [])
if entries:
    st.dataframe(
        [{"step": e["step"].get("step"), "playbook": e["step"].get("playbook"),
          "action": e["step"].get("action"), "result": e["step"].get("result"),
          "row_hash": e["row_hash"][:12] + "…"} for e in entries],
        use_container_width=True, hide_index=True)
    with st.expander("Raw audit JSON (tamper-evidence)"):
        st.json(entries)
