"""Shared dashboard config: theme, API helpers, sidebar (docs/UI.md §Shared).

Every page talks to FastAPI only — never the DB directly. Every API failure returns {}
and shows an error card (catch-and-degrade), never a stack trace or blank page.
"""
from __future__ import annotations

import os

import requests
import streamlit as st

try:
    from streamlit_autorefresh import st_autorefresh
except Exception:  # noqa: BLE001 — auto-refresh is optional; manual refresh still works
    st_autorefresh = None

API_BASE_URL = os.environ.get("NEXUS_API_BASE", "http://localhost:8000")

# dark cyber theme (docs/UI.md)
BG = "#0A0E2A"
PANEL = "#111634"
ACCENT = "#00D4FF"
THREAT = "#FF3B3B"
WARN = "#FFB020"
SAFE = "#28D17C"
GOLD = "#FFD447"
TEXT = "#E6ECFF"
MUTED = "#8AA0C8"

LEVEL_COLOR = {"LOW": SAFE, "MEDIUM": WARN, "HIGH": THREAT, "CRITICAL": "#FF1461"}


def api_get(ep: str, params: dict | None = None) -> dict | list:
    try:
        r = requests.get(f"{API_BASE_URL}{ep}", params=params, timeout=5)
        r.raise_for_status()
        return r.json()
    except Exception as e:  # noqa: BLE001 — degrade, never crash the page
        st.error(f"⚠️ API unreachable: `GET {ep}` — is the server running? ({e})")
        return {}


def api_post(ep: str, body: dict | None = None) -> dict:
    try:
        r = requests.post(f"{API_BASE_URL}{ep}", json=body or {}, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception as e:  # noqa: BLE001
        st.error(f"⚠️ API error: `POST {ep}` ({e})")
        return {}


def inject_theme() -> None:
    st.markdown(f"""
    <style>
      .stApp {{ background: {BG}; color: {TEXT}; }}
      section[data-testid="stSidebar"] {{ background: {PANEL}; }}
      div[data-testid="stMetric"] {{ background: {PANEL}; border: 1px solid #1E2A55;
          border-radius: 12px; padding: 14px 16px; }}
      h1, h2, h3 {{ color: {TEXT}; letter-spacing: .3px; }}
      .nx-pill {{ display:inline-block; padding:3px 10px; border-radius:999px;
          font-size:12px; font-weight:600; }}
      .nx-card {{ background:{PANEL}; border:1px solid #1E2A55; border-radius:14px;
          padding:16px 18px; margin-bottom:12px; }}
      .stButton>button {{ background:{ACCENT}; color:#00131c; border:0; border-radius:10px;
          font-weight:700; }}
    </style>""", unsafe_allow_html=True)


def pill(text: str, color: str) -> str:
    return f'<span class="nx-pill" style="background:{color}22;color:{color};border:1px solid {color}55">{text}</span>'


def sidebar() -> int:
    with st.sidebar:
        st.markdown(f"## <span style='color:{ACCENT}'>◈ NEXUS</span>", unsafe_allow_html=True)
        st.caption("Powered by the HIDRA Engine")
        metrics = api_get("/api/metrics")
        ok = isinstance(metrics, dict) and metrics != {}
        st.markdown("Engine status: " + pill("● ONLINE" if ok else "● OFFLINE",
                                             SAFE if ok else THREAT), unsafe_allow_html=True)
        live = st.toggle("Live auto-refresh", value=False,
                         help="Poll the API on a timer. Off during a scripted demo so it can't reload mid-click.")
        refresh = st.slider("Auto-refresh (s)", 5, 60, 15, disabled=not live)
        if live and st_autorefresh is not None:
            st_autorefresh(interval=refresh * 1000, key="nx_autorefresh")  # normal rerun, preserves state
        st.caption("Pages: Overview → Identity → Alerts → Attribution → Response → Twin → Evolution")
    return refresh


def page_header(title: str, subtitle: str = "") -> None:
    st.set_page_config(page_title=f"NEXUS · {title}", page_icon="◈", layout="wide")
    inject_theme()
    st.markdown(f"# {title}")
    if subtitle:
        st.caption(subtitle)
