"""Live pipeline-flow diagram (plotly) — the non-technical 'what is happening' glance.

Reads a small stats dict (all figures come from the API) and draws every stage of the NEXUS
pipeline as a labelled station with a live count; stations light up as data flows through them
during the SILENT VAULT replay. Deliberately plain-language so a non-engineer gets it at a glance.
"""
from __future__ import annotations

import plotly.graph_objects as go

from dashboard.config import ACCENT, BG, GOLD, MUTED, PANEL, SAFE, TEXT, THREAT, WARN

# station id -> (x, y, plain-language title, one-line explanation)
_STATIONS = {
    "logs":  (0.0, 2.0, "① Activity Logs", "Every login, command &\nfile touch across the org"),
    "hidra": (1.4, 2.0, "② HIDRA Risk Brain", "Scores WHO is risky by\nprivilege + what they can reach"),
    "anom":  (2.8, 2.0, "③ Anomaly Watch", "Flags behaviour that breaks\nthe learned normal"),
    "attrib":(4.2, 2.0, "④ Threat Attribution", "Names the attacker technique\n(MITRE ATT&CK) with citations"),
    "resp":  (5.6, 2.0, "⑤ Auto Response", "Contains low-risk threats\ninstantly, safely"),
    "audit": (7.0, 2.0, "⑥ Audit Ledger", "Tamper-proof record of\nevery action taken"),
    "vuln":  (1.4, 3.4, "◆ Vulnerability Scan", "Ranks CVEs by WHO can\nreach the weak box"),
    "approve":(5.6, 0.6, "◆ Human Approvals", "High-blast actions wait\nfor an operator's OK"),
    "twin":  (7.0, 0.6, "◆ Digital Twin", "What-if: 'disable X' →\nsee crown jewels protected"),
}
# directed connectors between stations
_EDGES = [("logs", "hidra"), ("hidra", "anom"), ("anom", "attrib"), ("attrib", "resp"),
          ("resp", "audit"), ("vuln", "hidra"), ("resp", "approve"), ("approve", "audit"),
          ("audit", "twin")]


def _rgba(hexcolor: str, alpha: float) -> str:
    h = hexcolor.lstrip("#")
    return f"rgba({int(h[0:2], 16)},{int(h[2:4], 16)},{int(h[4:6], 16)},{alpha})"


def _count_color(station: str, stats: dict, campaign: bool) -> tuple[str, str]:
    n = stats.get(station, 0)
    if station == "hidra" and campaign:
        return f"{n}", THREAT
    if station == "approve" and stats.get("approve", 0) > 0:
        return f"{n}", WARN
    if station == "audit":
        return f"{n}", GOLD if n else MUTED
    if n:
        return f"{n}", ACCENT
    return "—", MUTED


def pipeline_flow_figure(stats: dict) -> go.Figure:
    campaign = stats.get("profile") == "CAMPAIGN_ACTIVE"
    fig = go.Figure()

    # connectors first (arrows via annotations so flow direction reads clearly)
    for a, b in _EDGES:
        x0, y0 = _STATIONS[a][0], _STATIONS[a][1]
        x1, y1 = _STATIONS[b][0], _STATIONS[b][1]
        fig.add_annotation(x=x1, y=y1, ax=x0, ay=y0, xref="x", yref="y", axref="x", ayref="y",
                           showarrow=True, arrowhead=3, arrowsize=1.3, arrowwidth=2,
                           arrowcolor="#2C3A6B", opacity=0.9)

    xs, ys, texts, colors, sizes, hovers = [], [], [], [], [], []
    for sid, (x, y, title, desc) in _STATIONS.items():
        count, color = _count_color(sid, stats, campaign)
        xs.append(x); ys.append(y)
        texts.append(f"<b>{title}</b><br><span style='color:{color};font-size:20px'>{count}</span>")
        colors.append(color)
        sizes.append(78 if sid in ("logs", "hidra", "anom", "attrib", "resp", "audit") else 66)
        hovers.append(f"<b>{title}</b><br>{desc.replace(chr(10), '<br>')}")

    fig.add_trace(go.Scatter(
        x=xs, y=ys, mode="markers+text", text=texts, textposition="bottom center",
        textfont=dict(color=TEXT, size=12),
        marker=dict(size=sizes, color=[_rgba(c, 0.13) for c in colors],
                    line=dict(color=colors, width=3), symbol="circle"),
        hovertext=hovers, hoverinfo="text"))

    # station glyphs (the plain-language captions on hover already carry the explanation)
    for sid, (x, y, _t, desc) in _STATIONS.items():
        fig.add_annotation(x=x, y=y, text=desc.split("\n")[0], showarrow=False,
                           font=dict(color=MUTED, size=9), yshift=0, opacity=0)

    if campaign:
        fig.add_annotation(x=3.5, y=4.15, text="🔴 CAMPAIGN ACTIVE — weights shifted toward privilege & reach",
                           showarrow=False, font=dict(color=THREAT, size=14, family="monospace"))

    fig.update_layout(
        paper_bgcolor=BG, plot_bgcolor=BG, showlegend=False,
        margin=dict(l=10, r=10, t=40, b=10), height=430,
        xaxis=dict(visible=False, range=[-0.6, 7.8]),
        yaxis=dict(visible=False, range=[0.0, 4.4]))
    return fig
