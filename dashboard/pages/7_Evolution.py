"""Page 7 — Evolution (shell). Status strip reads the EVOLVE endpoints; they are P7 stubs (501)
until P9 replaces them with the real self-evolving loop (docs/EVOLVE.md §5)."""
from __future__ import annotations

import pathlib
import sys

_root = pathlib.Path(__file__).resolve()
while _root.parent != _root and not (_root / "main.py").exists():
    _root = _root.parent
sys.path.insert(0, str(_root))

import requests  # noqa: E402
import streamlit as st  # noqa: E402

from dashboard.config import ACCENT, API_BASE_URL, MUTED, SAFE, TEXT, WARN, page_header, pill, sidebar  # noqa: E402

page_header("Evolution", "How NEXUS learns from every incident — bounded, audited, reversible")
sidebar()


def _probe(ep: str):
    try:
        r = requests.get(f"{API_BASE_URL}{ep}", timeout=5)
        return r.status_code, (r.json() if r.headers.get("content-type", "").startswith("application/json") else {})
    except Exception:  # noqa: BLE001
        return 0, {}


code, status = _probe("/api/evolve/status")
active = code == 200

st.markdown("### EVOLVE loop: " + (pill("ACTIVE", SAFE) if active else pill("PENDING (P9)", WARN)),
            unsafe_allow_html=True)

if active:
    c1, c2, c3 = st.columns(3)
    c1.metric("Cycles run", status.get("cycle_count", 0))
    c2.metric("Config version", status.get("current_config_version", "—"))
    c3.metric("Enabled", str(status.get("enabled", False)))
    st.markdown("#### Evolution log")
    log_code, log = _probe("/api/evolve/log")
    st.json(log if isinstance(log, list) else [])
    b1, b2, b3 = st.columns(3)
    b1.button("▶ Run one cycle now")
    b2.button("⏸ Freeze")
    b3.button("↩ Rollback")
else:
    st.info("The self-evolving loop is scaffolded and its endpoints are live as 501 stubs. "
            "Phase 9 wires the five bounded mechanisms (threshold tuning, CARW weight nudging, "
            "playbook efficacy, institutional memory, campaign learning) with drift caps, "
            "poisoning guards, rollback and freeze.")
    st.markdown("#### What will appear here after P9")
    st.markdown(
        f"<div class='nx-card' style='color:{MUTED}'>"
        "• Config-version timeline with every bounded change<br>"
        "• A/B beat: detection quality before vs after learning<br>"
        "• Drift summary against immutable min/max bounds<br>"
        "• One-click <b>Run cycle</b> / <b>Freeze</b> / <b>Rollback</b> (audited)</div>",
        unsafe_allow_html=True)
