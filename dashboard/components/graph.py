"""Identity-graph network map (plotly). Reliable in Streamlit — no pyvis HTML embed.

Colour legend (non-technical): red = compromised, orange = at-risk, gold = crown jewel,
cyan = person/account, grey = device/asset. Node size ∝ how much it can reach (blast radius).
"""
from __future__ import annotations

import networkx as nx
import plotly.graph_objects as go

from dashboard.config import ACCENT, BG, GOLD, MUTED, THREAT, WARN, TEXT

CROWN = {"EXAM_DB", "SCADA_GW", "AD_DC01"}
_TYPE_COLOR = {"user": ACCENT, "service_account": "#B08CFF", "device": "#6C7CB0",
               "api_key": "#B08CFF", "asset": "#89B4FF"}


def _node_color(nid: str, ntype: str, compromised: set, at_risk: set) -> str:
    if nid in compromised:
        return THREAT
    if nid in at_risk:
        return WARN
    if nid in CROWN:
        return GOLD
    return _TYPE_COLOR.get(ntype, MUTED)


def network_figure(graph_data: dict, compromised=None, at_risk=None, path_edges=None,
                   title: str = "") -> go.Figure:
    compromised = set(compromised or [])
    at_risk = set(at_risk or [])
    path_set = {(e["from"], e["to"]) for e in (path_edges or [])}

    g = nx.DiGraph()
    for n in graph_data.get("nodes", []):
        g.add_node(n["id"], **n)
    for e in graph_data.get("edges", []):
        g.add_edge(e.get("from") or e.get("source"), e.get("to") or e.get("target"),
                   edge_type=e.get("edge_type", ""))
    if g.number_of_nodes() == 0:
        return go.Figure().update_layout(paper_bgcolor=BG, plot_bgcolor=BG, height=520)

    pos = nx.spring_layout(g, seed=42, k=0.9, iterations=60)

    # edges (highlight attack path)
    edge_traces = []
    for u, v, d in g.edges(data=True):
        hot = (u, v) in path_set
        x0, y0 = pos[u]; x1, y1 = pos[v]
        edge_traces.append(go.Scatter(
            x=[x0, x1, None], y=[y0, y1, None], mode="lines",
            line=dict(width=3 if hot else 1, color=THREAT if hot else "#243156"),
            hoverinfo="skip", showlegend=False))

    xs, ys, colors, sizes, texts, hovers = [], [], [], [], [], []
    for nid in g.nodes():
        nd = g.nodes[nid]
        ntype = nd.get("node_type", "")
        xs.append(pos[nid][0]); ys.append(pos[nid][1])
        colors.append(_node_color(nid, ntype, compromised, at_risk))
        deg = g.degree(nid)
        sizes.append(16 + 4 * min(deg, 8) + (10 if nid in CROWN else 0))
        texts.append(nid if (nid in CROWN or nid in compromised or nid in at_risk) else "")
        crit = nd.get("criticality")
        hovers.append(f"<b>{nid}</b><br>type: {ntype}"
                      + (f"<br>criticality: {crit}" if crit else "")
                      + (f"<br>role: {nd.get('role')}" if nd.get("role") else ""))

    node_trace = go.Scatter(
        x=xs, y=ys, mode="markers+text", text=texts, textposition="top center",
        textfont=dict(color=TEXT, size=10),
        marker=dict(size=sizes, color=colors, line=dict(width=1.5, color="#0A0E2A")),
        hovertext=hovers, hoverinfo="text", showlegend=False)

    fig = go.Figure(edge_traces + [node_trace])
    fig.update_layout(
        title=dict(text=title, font=dict(color=TEXT)),
        paper_bgcolor=BG, plot_bgcolor=BG, height=520,
        margin=dict(l=10, r=10, t=40, b=10),
        xaxis=dict(visible=False), yaxis=dict(visible=False))
    return fig
