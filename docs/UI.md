# UI — Streamlit SOC Dashboard Specification (v2, merged)
> 7 pages, dark cyber theme (`#0A0E2A` bg, `#00D4FF` accent, `#FF3B3B` threat). Talks to FastAPI at `localhost:8000`. Every API failure shows an error card — never a stack trace or blank page.

## Page order (matches NEXUS-BUILD.md §10; renumbered from v1)
1 Overview · 2 Identity Risk · 3 Alerts & Anomalies · 4 Attribution · 5 Response & Audit · 6 Digital Twin · 7 Evolution (spec: `EVOLVE.md` §5). Alerts page gains TP/FP verdict buttons; Attribution cards gain CONFIRM/REJECT.

## Shared — `dashboard/config.py`
```python
API_BASE_URL = "http://localhost:8000"
def api_get(ep, params=None) -> dict     # timeout=5, on error st.error + return {}
def api_post(ep, body) -> dict           # timeout=10, on error st.error + return {}
```
Sidebar: NEXUS logo + "Powered by HIDRA Engine", auto-refresh slider (5–60s, default 15), engine status pill (green if `/api/metrics` responds).

## 1. Overview — `pages/1_Overview.py`  ← demo starts here
KPI row: identities monitored · active alerts · MTTD (from `/api/metrics`) · pending approvals. Risk-tier donut (LOW/MED/HIGH/CRIT counts). **Campaign banner** appears red when weight profile = CAMPAIGN_ACTIVE. Primary button **▶ Replay Attack** → `POST /api/simulate/attack` (Operation SILENT VAULT) → toast with scenario_id; other pages then light up.

## 2. Identity Risk — `pages/2_Identity_Risk.py`
Header metrics (total / HIGH / CRITICAL). Sortable table: ID · role · score · level · blast radius · action button. Drill-down on select:
- CARW breakdown: bar of the 5 dimension scores × `active_weights` (shows weight shift under campaign).
- 14-feature latest-window bar/radar.
- Graph neighborhood (`/api/identities/{id}/graph`).
```python
def render_dimension_breakdown(breakdown, active_weights): ...  # red >0.7, orange >0.4, else green
def render_risk_timeline(history): ...                          # st.line_chart 24h
```

## 3. Alerts & Anomalies — `pages/3_Alerts.py`
Live table: time · id · score · level · top signal. Select → per-feature contribution horizontal bar (from `AnomalyEvent.top_features`). Optional manual "Inject event" for ad-hoc demo.

## 4. Attribution — `pages/4_Attribution.py`
Kill-chain stage tracker (horizontal flow, confirmed red / predicted dashed-orange). Technique cards: T-id, name, confidence, **citation to retrieved chunk**. ATT&CK frequency heatmap (`/api/attribution/attack-map`, plotly). Active-campaigns panel with targeted identities + confidence. "Predicted next move" callout.
```python
def attack_chain_display(ttp_cluster, predicted): ...   # st.columns with arrows
def render_attack_heatmap(data): ...                    # plotly go.Heatmap, tactic × technique
```

## 5. Response & Audit — `pages/5_Response.py`  ← auditability money page
Top: **pending approvals** cards — id, score, blast, recommended playbook, TTPs, **[✅ Approve & Execute] [❌ Reject]** → `POST /api/response/{id}/approve|deny`. Bottom: autonomous-actions log table (time · identity · playbook · status) + metrics strip (automation rate, avg response). **Audit chain badge**: call `/api/audit` → "Audit chain: VERIFIED ✅" (green) or "TAMPERED ✗" (red). Row expander shows full audit JSON.

## 6. Digital Twin — `pages/6_Digital_Twin.py`
Left config: attack type · entry identity · target asset · optional control change. **▶ Run** → `POST /api/twin/simulate`. Right: graph render — compromised red, at-risk orange, safe green, node size ∝ blast radius. Bottom: impact tier, attack path, crown-jewels reached, breaking playbook, before/after reachability when a control change is applied. Full-report + export-JSON buttons.
```python
def render_identity_graph(graph_data, compromised): ...  # pyvis OR plotly network — pick whichever renders reliably in Streamlit (verify at build; graceful fallback to a static plotly scatter+lines if pyvis embed misbehaves)
```

## Money-shot flow (record this)
Overview ▶ Replay Attack → Alerts cascade → `u_priya_hr` risk climbs on Identity Risk, profile flips CAMPAIGN_ACTIVE → Attribution kill chain fills with cited techniques → Response auto-executes PB-1 (blast 1), PB-2 waits for approval → approve → Audit chain grows & VERIFIED → Twin: disable `svc_backup`, crown-jewel reachability drops.

## Run
```bash
streamlit run dashboard/app.py --server.port 8501
```
