"""NEXUS SOC dashboard entry (docs/UI.md). Run: streamlit run dashboard/app.py --server.port 8501.

Streamlit puts this file's folder on sys.path; we add the project ROOT so `dashboard.*` and
`config`/`main` imports resolve from any page depth.
"""
from __future__ import annotations

import pathlib
import sys

_root = pathlib.Path(__file__).resolve()
while _root.parent != _root and not (_root / "main.py").exists():
    _root = _root.parent
sys.path.insert(0, str(_root))

import streamlit as st  # noqa: E402

from dashboard.config import ACCENT, MUTED, TEXT, inject_theme, sidebar  # noqa: E402

st.set_page_config(page_title="NEXUS", page_icon="◈", layout="wide")
inject_theme()
sidebar()

st.markdown(f"# <span style='color:{ACCENT}'>◈ NEXUS</span> — Cyber Resilience Platform",
            unsafe_allow_html=True)
st.caption("Autonomous identity-threat detection, attribution, response & self-evolution — HIDRA Engine")

st.markdown(f"""
<div style='color:{TEXT};font-size:16px;line-height:1.7'>
NEXUS watches every identity's behaviour, scores <b>who is dangerous</b> by what they can reach,
attributes live attacks to <b>MITRE ATT&CK</b> techniques (with citations), and contains low-risk
threats automatically while escalating the rest — every action written to a <b>tamper-proof ledger</b>.
</div>
""", unsafe_allow_html=True)

st.markdown(f"<p style='color:{MUTED}'>👈 Start on <b>Overview</b> and press "
            f"<b>▶ Replay Attack</b> to watch Operation SILENT VAULT flow through the whole system.</p>",
            unsafe_allow_html=True)
