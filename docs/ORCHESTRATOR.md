# ORCHESTRATOR — Pipeline Mechanics (deep-dive)
> `core/orchestrator.py`. Plain async Python. Deterministic control flow; agents are pluggable; every hop audited.

## 1. Contract
```python
class Orchestrator:
    def __init__(self, hidra: HIDRAEngine, agents: dict[str, BaseAgent], session_factory): ...
    async def process_event(self, raw_event: dict) -> PipelineState
    async def replay_scenario(self, scenario_name: str = "silent_vault") -> ScenarioRunReport
    async def run_vuln_cycle(self) -> None            # scheduled/on-demand
    async def run_twin(self, request: TwinRequest) -> SimulationResult
```

## 2. Control flow for one event
```
process_event(raw):
  state = PipelineState(raw_event=raw)
  state = await anomaly_agent.run(state)                       # always
  if state.anomaly_event is None: persist(state); return       # below threshold — cheap path
  state = await attribution_agent.run(state)                   # RAG + LLM (offline-safe)
  state = await response_agent.run(state)                      # rule-based select + gate + execute/escalate
  persist(state); notify_dashboard(state); return state
```
Rules:
- **No agent raises through the pipeline.** Each `run()` catches internally, sets `state.errors.append({agent, error})`, and returns state. A failed attribution never blocks response (response falls back to risk-only selection); a failed response never loses the alert.
- **Timeout per agent**: anomaly 2s, attribution 25s (LLM), response 5s, enforced with `asyncio.wait_for`; timeout → same degrade path.
- **Idempotency**: `event_id = sha256(canonical_json(raw_event))`; re-processing the same event is a no-op (test this — the demo Replay button can be double-clicked).

## 3. Scenario replay
```python
async def replay_scenario(name):
    events = attack_scenarios.load(name)          # deterministic, timestamped
    report = ScenarioRunReport(scenario=name)
    for ev in events:                             # sequential, honoring stage order
        st = await self.process_event(ev)
        report.record(ev, st)
    report.finalize(ground_truth=attack_scenarios.ground_truth(name))
    save(report)                                  # eval + /api/metrics read this
    return report
```
`ScenarioRunReport` captures per-stage: injected_ts, detected(bool), detection_ts, attributed_ttps, actions_taken → this IS the MTTD/precision raw material.

## 4. Scheduling (demo-simple)
No celery/cron. A lightweight asyncio background task started in FastAPI lifespan ticks simulated time: vuln cycle every simulated 6h, evolve cycle every simulated 15min (both also triggerable via API for the demo). Guard with a single asyncio.Lock so cycles never overlap.

## 5. Notification to dashboard
No WebSockets (Streamlit polls). `notify_dashboard` = write a `dashboard_events` row (ts, kind, ref_id); Streamlit pages poll their endpoints on the refresh interval. Keep it boring; boring survives demos.

## 6. Wiring (dependency injection, no globals)
`main.py` lifespan constructs: session_factory → HIDRAEngine → LLMClient → ChromaClient → agents dict → Orchestrator → stored on `app.state`. Tests construct the same graph with fakes (see TESTING.md). No module-level singletons anywhere — this is what makes the whole system testable.

## 7. Invariants (asserted in the P5 regression test, re-run every later phase)
1. Every emitted AnomalyEvent has a persisted RiskScore.
2. Every playbook execution OR escalation has ≥1 audit row; chain verifies.
3. No auto-executed playbook with identity blast_radius > BLAST_RADIUS_LIMIT (scan audit log).
4. Replaying SILENT VAULT twice from clean state yields byte-identical ScenarioRunReport (determinism).
5. With `DEMO_MODE=offline` and network disabled, replay completes with zero exceptions.
