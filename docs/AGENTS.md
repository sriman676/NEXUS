# NEXUS Agents — Implementation Specification (v2, merged)
> Five agents on a plain **async Python orchestrator** (LangGraph removed — see NEXUS-BUILD.md §2.1). All anchored to HIDRA risk scores.

## 0. Framework — `core/orchestrator.py` + `agents/base.py`

```python
@dataclass
class PipelineState:                      # replaces the old LangGraph TypedDict
    identity_id: str
    raw_event: dict
    risk: RiskScore | None = None
    anomaly_event: AnomalyEvent | None = None
    attribution: AttributionResult | None = None
    playbook_selected: str | None = None
    playbook_result: dict | None = None
    escalate: bool = False

@dataclass
class AgentResult:
    agent: str
    verdict: str
    confidence: float
    evidence: list[dict]
    llm_used: bool

class BaseAgent:
    async def run(self, state: PipelineState) -> PipelineState  # subclasses implement
    # every run() writes one structured audit entry (see PLAYBOOKS.md hash chain)
```

Deterministic pipeline (conditional edges become plain `if`):
```
event → AnomalyAgent → (anomaly_score > ANOMALY_THRESHOLD?) → AttributionAgent
      → ResponseAgent → audit → done
VulnAgent: scheduled/on-demand.  TwinAgent: on-demand only.
```

## 1. Anomaly Agent — `agents/anomaly_agent.py` (no LLM; pure ML — say so to judges)

Steps (old LangGraph nodes → sequential methods):
1. `ingest_event` — validate raw log dict `{timestamp, src_ip, dst_ip, user_id, event_type, bytes_sent, bytes_recv, status_code, ...}`.
2. `attribute_to_identity` — resolve user_id/device/src_ip → canonical identity via `IdentityGraph.get_identity_neighbours()`; unknown → create `unknown_entity` node (itself suspicious).
3. `extract_features` — `HybridDetector.extract_features()` → 14-vector.
4. `score` — `HIDRAEngine.process_event()` → RiskScore.
5. Threshold check: emit `AnomalyEvent` iff `anomaly_score > ANOMALY_THRESHOLD (0.65)`.

```python
class AnomalyEvent(BaseModel):
    event_id: str; identity_id: str
    anomaly_score: float; risk_level: str
    top_features: list[tuple[str, float]]   # per-feature contribution (z-score attribution) — explainability in UI
    timestamp: datetime; source_event: dict
```

## 2. Attribution Agent — `agents/attribution_agent.py` (RAG + LLM)

Steps:
1. `load_context` — identity access scope, blast radius, last-24h alerts for the identity cluster.
2. `rag_query` — `retrieve.query_for_attribution()` (query-construction rules in `RAG.md` §4), top-k=6 from `attck_techniques` + `certin_advisories`.
3. `llm_attribution` — one call via `llm/client.py` with `ATTRIBUTION_SYSTEM` (prompts in NEXUS-BUILD.md §7). **Post-validate: drop any T-ID not present in the retrieved chunks** (anti-hallucination gate; unit-tested).
4. `predict_next_stage` — second LLM call (or same call, one JSON) → likely next techniques in the kill chain.
5. `update_threat_env` — `CARWRiskScorer.update_threat_environment(ttp_cluster)` → weight profile may flip to `CAMPAIGN_ACTIVE` (dashboard banner).

Campaign naming rule: `UNATTRIBUTED-CAMPAIGN-<n>` unless a retrieved chunk names one. Never invent APT names.

```python
class AttributionResult(BaseModel):
    event_id: str; identity_id: str
    ttp_cluster: list[dict]           # [{id, name, confidence}] — validated against corpus
    campaign_id: Optional[str]
    kill_chain_stage: str             # Initial Access … Exfiltration
    predicted_next_ttps: list[str]
    attribution_confidence: float
    citations: list[str]              # chunk ids shown in UI
    timestamp: datetime
```

## 3. Response Agent — `agents/response_agent.py`

**Rule-based playbook selection (deterministic — NOT an LLM decision; keep the old table):**
```
CRITICAL + blast_radius ≤ BLAST_RADIUS_LIMIT → isolate_endpoint  (+ snapshot_state)
CRITICAL + blast_radius > limit               → escalate_human
HIGH + new_device_flag                        → revoke_credential
HIGH + exfil_ratio > 2.0                      → block_ip + snapshot_state
HIGH (other)                                  → revoke_credential
MEDIUM                                        → monitor_enhanced (alert only)
```
**Blast-radius gate (hard-coded safety boundary):** auto-execute iff `risk_score > RISK_HIGH_THRESHOLD (0.75)` AND `blast_radius ≤ BLAST_RADIUS_LIMIT (5)`. Else write to `escalation_queue` for one-click human approve/deny in the dashboard. LLM is used ONLY to write the human-readable incident summary (`INCIDENT_SUMMARY_SYSTEM`), never to choose or gate actions.

Execution + audit: see `PLAYBOOKS.md`.

## 4. Vuln Agent — `agents/vuln_agent.py` (scheduled every 6h simulated-time + on-demand)

1. `load_cves` — offline-first: `data/fixtures/cve_snapshot.json`; optional live NVD 2.0 refresh when `DEMO_MODE=online` (URL in config; verify at build time; never invent CVE IDs — fixture population rules in NEXUS-BUILD.md §5.4).
2. `filter_relevant` — match CVE product/OS strings against device node attributes.
3. `identity_scope_weighting` — the innovation:
```
priority = CVSS_normalised × asset_criticality_factor × (1 + privilege_amplifier)
privilege_amplifier: +0.5 if exploitable BY a HIGH/CRITICAL-risk identity,
                     +0.3 if on a device REACHABLE by one, else 0
```
4. `llm_rank_summary` — optional LLM pass for plain-English remediation notes per top-10 (offline: template).
5. `write_queue` — upsert to `vuln_queue` table; dashboard reads it. Include a unit test proving the identity term reorders the queue vs CVSS-only.

## 5. Twin Agent — `agents/twin_agent.py` (on-demand; operates on a graph COPY, never live)

1. `load_snapshot(timestamp="latest")` → in-memory copy.
2. `configure_scenario` — `{attack_type: lateral_movement|privilege_escalation|data_exfil|ransomware, entry_identity, ttps_to_simulate, control_change?}`.
3. `simulate_attack_path` — TTP-guided traversal (e.g. lateral movement traverses LOGGED_IN_FROM/CAN_REACH edges), NetworkX simple paths, `max_hops=5`; record compromised nodes + path.
4. `compute_impact` — identities affected, highest privilege reached, crown-jewel touches, tier LOW|MEDIUM|HIGH|CATASTROPHIC.
5. `what_if` — apply `control_change` (e.g. disable `svc_backup`), re-run, show Δ reachable crown jewels (the before/after money shot).
6. `narrate` — LLM (`TWIN_EXPLAIN_SYSTEM`): attack narrative + which NEXUS playbooks would have broken the chain. Offline: template from path facts.

```python
class SimulationResult(BaseModel):
    scenario_id: str; attack_type: str; entry_identity: str
    compromised_identities: list[str]
    traversal_path: list[dict]        # [{from, to, via_ttp}]
    impact_tier: str
    crown_jewels_reached: list[str]
    defensive_recommendations: list[str]
    breaking_playbooks: list[str]
    narrative: str; simulated_at: datetime
```
