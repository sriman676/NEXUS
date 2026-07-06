# EVOLVE — Self-Evolving Adaptation Loop (Layer 6)
> NEXUS learns from its own operation: analyst feedback and outcome signals continuously tune detection, attribution, and response — within hard bounds, fully audited, freezable. This is the "self-evolving" differentiator AND a safety story in one.

## 0. Design stance (say this to judges)
Uncontrolled self-modification in a CNI security system would itself be a threat. EVOLVE therefore obeys four invariants, enforced in code and unit-tested:
1. **Bounded** — every adaptation has a hard min/max and a per-cycle step cap.
2. **Reversible** — every adaptation writes a versioned config snapshot; one-click rollback.
3. **Audited** — every adaptation is a hash-chained audit entry (same chain as playbooks).
4. **Freezable** — `EVOLVE_ENABLED=false` stops all adaptation instantly; detection keeps running on last-good config.

## 1. Signal sources (inputs to the loop)
| Signal | Where it comes from | Table |
|---|---|---|
| Alert verdicts (TP/FP) | analyst marks alerts in dashboard (new buttons on Alerts page) | `alert_feedback` |
| Escalation decisions | approve/deny already captured | `escalation_queue` |
| Attribution confirmations | analyst confirms/rejects technique cards | `attribution_feedback` |
| Playbook outcomes | success/failed from executor | `audit_log` |
| Scenario ground truth (eval mode only) | `data/attack_scenarios.ground_truth()` | in-memory |

## 2. The five adaptation mechanisms — `evolve/engine.py`

### E1 — Threshold tuner (per cohort)
```
if FP_rate(cohort, window) > 0.30: ANOMALY_THRESHOLD[cohort] += 0.02
if FN observed (missed ground-truth stage or analyst-flagged miss): -= 0.02
bounds [0.50, 0.80]; step cap 0.02/cycle
```
Deterministic arithmetic — no LLM in the loop.

### E2 — CARW weight nudger
On each **confirmed** attribution, nudge the dimension weights that predicted it upward and renormalize:
```
w[d] += 0.01 per confirmation (cap ±0.05 total drift from base per dimension); renormalize to sum 1.0
```
Rejected attribution → reverse nudge. Base weights always recoverable (`reset_weights()`).

### E3 — Baseline refresher (concept drift)
Scheduled (simulated 24h): retrain per-identity/cohort IsolationForests including windows the analyst verdicted BENIGN since last train. Windows verdicted MALICIOUS are excluded from training (poisoning guard). Old model kept on disk (`models/archive/`) until new model passes a sanity check: known ground-truth attack windows must still score anomalous — if not, refresh is REJECTED and logged (self-evolution with a regression gate).

### E4 — Playbook efficacy ranking
`efficacy(pb) = successes / executions` (Laplace-smoothed). The Response Agent's recommendation ORDER (not the safety gate — the blast-radius gate never adapts) uses efficacy to break ties. The gate itself is immutable by design; state this explicitly.

### E5 — Institutional memory (RAG write-back)
On confirmed incident closure, write a synthesized incident record (identity pattern, feature signature, confirmed TTPs, effective playbook) into a new ChromaDB collection `nexus_incidents`. The Attribution Agent retrieves from it alongside ATT&CK — future similar incidents attribute faster with a "similar past incident" citation. Offline-safe: pure local embeddings.

## 3. The loop — `evolve/loop.py`
```
every CYCLE (simulated 15 min, or on-demand via API):
  collect new feedback since last cycle
  run E1..E5 where signals exist
  write EvolutionEvent per change: {mechanism, before, after, evidence_ids, config_version}
  snapshot config → config_versions table
  append audit entries
```
```python
class EvolutionEvent(BaseModel):
    event_id: str; mechanism: str          # E1..E5
    parameter: str; before: float | dict; after: float | dict
    evidence_ids: list[str]; config_version: int
    ts: datetime
```

## 4. API additions (extends docs/API.md)
```
POST /api/feedback/alert/{event_id}        body {verdict: TP|FP, operator_id}
POST /api/feedback/attribution/{id}        body {verdict: CONFIRM|REJECT, operator_id}
GET  /api/evolve/log                       → EvolutionEvents (?limit=50)
GET  /api/evolve/status                    → {enabled, cycle_count, current_config_version, drift_summary}
POST /api/evolve/cycle                     → run one cycle now (demo button)
POST /api/evolve/rollback/{config_version} → restore snapshot (audited)
POST /api/evolve/freeze | /unfreeze
```

## 5. Dashboard — new Page 7 "Evolution" (extends docs/UI.md)
- Status strip: ENABLED/FROZEN, cycles run, config version.
- Timeline of EvolutionEvents (mechanism-colored), each expandable to before→after + evidence links.
- Threshold drift chart per cohort (line, with bound lines at 0.50/0.80).
- CARW weight drift chart (5 lines vs base, ±0.05 band shaded).
- Buttons: ▶ Run Evolution Cycle · ⏸ Freeze · ⟲ Rollback (select version).
Also: add TP/FP buttons to Alerts page rows and CONFIRM/REJECT to Attribution technique cards.

## 6. The self-evolution demo beat (money shot #2 — put in the video)
1. Replay SILENT VAULT → note metrics run A (alerts, FPs, time-to-attribution).
2. Analyst marks 2 FPs, confirms the true attribution, approves the gated playbook.
3. ▶ Run Evolution Cycle → Evolution page shows threshold + weight nudges + new incident memory.
4. Reset demo state (identities only, keep evolved config) → replay scenario variant B (`silent_vault_b`: same campaign, slightly different timing/identity — deterministic, defined in attack_scenarios.py).
5. Metrics run B: fewer FPs and faster attribution WITH a "similar past incident" citation.
6. `eval/run_benchmarks.py --compare-evolution` emits the A→B delta table. **These are the only self-evolution numbers ever shown — measured, not claimed.**

## 7. Eval additions (extends docs/EVAL.md)
`metrics.json` gains: `{evolution: {fp_before, fp_after, mttd_before_s, mttd_after_s, attribution_conf_before, after, cycles: n}}`. If the delta is not positive, report it honestly — the bounded design makes small deltas expected; honesty here is a credibility asset.

## 8. Threat notes on the loop itself (owner is a security researcher — judges will ask)
- **Feedback poisoning:** malicious FP-marking could raise thresholds. Mitigations implemented: step caps, bounds, MALICIOUS-verdict exclusion from training, and every feedback event carries operator_id in the audit chain. Mention; don't overbuild.
- **Drift runaway:** ±0.05 CARW cap + threshold bounds make runaway impossible by construction; include the unit test proving a 1000-cycle fuzz stays in bounds.
- The blast-radius safety gate is **excluded from adaptation** — state this in README and slide.

## 9. Files
```
evolve/
├── engine.py        # E1–E5 mechanisms (pure functions where possible)
├── loop.py          # cycle runner + snapshotting
└── models.py        # EvolutionEvent, ConfigSnapshot
db: alert_feedback, attribution_feedback, config_versions, evolution_log tables (see DB_SCHEMA.md)
```
Build order: Phase 9 (see phases/PHASE-09.md). Depends on P5 (agents+audit) and P7 (API).
