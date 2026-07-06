# API — FastAPI Endpoint Specifications (v2, merged)
> `main.py` factory + 6 routers. Pydantic models for every I/O. CORS open for localhost. Swagger at `/docs`.

## 1. App — `main.py`
```python
@asynccontextmanager
async def lifespan(app):
    init_db()                          # SQLite at data/nexus.db
    app.state.hidra = HIDRAEngine(); app.state.hidra.initialise()
    yield

app = FastAPI(title="NEXUS — Cyber Resilience Platform", version="2.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"])
for r in (identities, alerts, attribution, response, vulns, twin):
    app.include_router(r.router, prefix=f"/api/{r.PREFIX}", tags=[r.TAG])
```

## 2. Identities — `api/routers/identities.py`
```
GET  /api/identities                      → list[RiskScore]  (?threshold=0.65)   # high-risk table
GET  /api/identities/{id}/risk            → RiskScore
GET  /api/identities/{id}/graph           → {nodes, edges}  (depth=2 neighborhood)
GET  /api/identities/{id}/history         → risk sparkline rows  (?hours=24)
POST /api/identities/event                → RiskScore   (body: raw log event; runs HIDRA)
```

## 3. Alerts / Anomaly — `api/routers/alerts.py`
```
GET  /api/alerts                          → recent AnomalyEvents  (?limit=50&risk_level=)
GET  /api/alerts/{event_id}               → AnomalyEvent (full feature breakdown)
POST /api/simulate/attack                 → {scenario_id, triggered_risk_level}
      # replays Operation SILENT VAULT end-to-end (anomaly→attribution→response). THE demo button.
GET  /api/metrics                         → eval metrics.json (precision/recall/FPR/MTTD/attribution acc)
```

## 4. Attribution — `api/routers/attribution.py`
```
GET  /api/attribution/{cluster_id}        → AttributionResult
GET  /api/attribution/feed                → recent AttributionResults  (?limit=20)
GET  /api/attribution/attack-map          → {techniques:[{id,count,tactic}]}   # ATT&CK heatmap
GET  /api/attribution/active-campaigns    → [{campaign_id, targeted_identities, weight_profile}]
```

## 5. Response & Audit — `api/routers/response.py`
```
GET  /api/response/pending                → escalation_queue  (?status=OPEN)
POST /api/response/{item_id}/approve      → PlaybookResult   (body: {operator_id, playbook_override?})
POST /api/response/{item_id}/deny         → {status:REJECTED} (body: {operator_id, reason})
GET  /api/audit                           → {verified: bool, length: int, entries:[...]}  (?limit=100)
GET  /api/response/metrics                → {total_incidents, autonomous_actions, escalations,
                                             automation_rate, avg_response_time_s, playbook_success_rate}
```

## 6. Vulns — `api/routers/vulns.py`
```
GET  /api/vulns/queue                     → [{cve_id, cvss, identity_risk_weight, priority_rank,
                                              affected_products, remediation_guidance}]
POST /api/vulns/refresh                   → {job_id}   (background recompute)
GET  /api/vulns/identity/{id}/exposure    → CVEs affecting/exploitable-by identity
```

## 7. Twin — `api/routers/twin.py`
```
POST /api/twin/simulate                   → {simulation_id}
      # body: {attack_type, entry_identity, target_asset, ttps_to_simulate?, control_change?, snapshot_time="latest"}
GET  /api/twin/simulate/{simulation_id}   → SimulationResult | {status:"running"}
GET  /api/twin/graph                       → full identity graph node-link JSON
```

## 8. Shared models
```python
class ErrorResponse(BaseModel):    error: str; detail: str; timestamp: datetime
class PaginatedResponse(BaseModel): items: list; total: int; limit: int; offset: int
```

## 9. Run
```bash
uvicorn main:app --port 8000            # demo
uvicorn main:app --reload --port 8000   # dev
```
P7 exit gate: a `scripts/smoke_api.sh` curling every endpoint returns 200 + valid JSON against seeded demo state.
