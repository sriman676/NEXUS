# NEXUS — Identity-Centric Cyber Resilience for Critical National Infrastructure

> NEXUS makes **identity the correlation axis** across all five ET-Hackathon PS7 areas — behavioural
> **detection**, MITRE **attribution**, gated **response**, identity-weighted **vulnerability** triage,
> and digital-**twin** simulation — and then **provably improves itself, safely**, from analyst feedback.
> Powered by the HIDRA engine. Runs **fully offline** from committed fixtures + a recorded LLM cache.

Every metric below is produced by `eval/run_benchmarks.py` → `data/metrics.json`. Nothing is hand-typed.

---

## Quickstart (offline, deterministic)

```bash
python -m venv .venv && .venv\Scripts\activate      # Windows (use source .venv/bin/activate on *nix)
pip install -r requirements.lock.txt                # pinned, reproducible env
python scripts/setup_demo.py --reset                # seed SQLite + graph + baselines (seed=42)
pytest -q                                           # full suite, offline, deterministic

# two terminals:
uvicorn main:app --port 8000                        # API
streamlit run dashboard/app.py                      # dashboard → http://localhost:8501
```

First-ever `setup_demo` needs network once (downloads the MiniLM embedding model + MITRE ATT&CK STIX);
every run afterwards is offline. `DEMO_MODE=offline` is the default and needs no NIM key.

Regenerate metrics (optional):
```bash
python eval/run_benchmarks.py                       # scenario A + naive-baseline comparison
python eval/run_benchmarks.py --compare-evolution   # A → feedback → evolve → B delta
```

---

## Architecture

```mermaid
flowchart LR
  subgraph Ingest
    E[Events / logs] --> ORCH[Orchestrator\nasync, degrade-safe]
  end
  ORCH --> A1[Anomaly Agent\nper-identity IsolationForest]
  A1 --> HIDRA[HIDRA Engine\nIdentity Graph + CARW risk]
  A1 --> A2[Attribution Agent\nRAG over MITRE ATT&CK + institutional memory]
  A2 --> A3[Response Agent\nrule table + blast-radius gate]
  A3 --> AUD[(Hash-chained audit log)]
  HIDRA --> A4[Vuln Agent\nidentity-weighted CVE queue]
  HIDRA --> A5[Digital Twin\nwhat-if on a graph copy]
  A1 & A2 & A3 --> FB[Analyst feedback\nTP/FP · confirm/reject]
  FB --> EV[EVOLVE loop\nE1..E5 bounded · versioned · freezable]
  EV -->|per-cohort thresholds + CARW weight drift| HIDRA
  EV --> MEM[(nexus_incidents\ninstitutional memory)]
  MEM --> A2
  ORCH --> API[/FastAPI/] --> UI[Streamlit SOC console]
```

Detection reads the live EVOLVE config every event, so learned changes alter behaviour **with zero
frontend code change**. The blast-radius safety gate and the audit chain are **excluded from adaptation**.

---

## Measured results (`data/metrics.json`, git `125b6fe`)

Detection is windowed at 5 min; a window is malicious iff it overlaps an injected SILENT VAULT stage.

| Metric | NEXUS | Naive baseline* |
|---|---|---|
| Precision | 0.14 | 0.10 |
| **Recall** | **1.00** | 0.33 |
| FPR | 0.27 | 0.13 |
| F1 | 0.24 | 0.15 |
| Stages detected | **6 / 6** | — |

\* Baseline = static `|z|>3` on `bytes_out` + `failed_auth` only; no identity, graph, or adaptation (in-repo, same data, same definitions).

- **Attribution**: 0.83 technique-level accuracy (5/6 stages), **100% citation coverage** (cites only retrieved corpus chunks).
- **Response**: 2 autonomous actions, **0 blast-radius gate violations** (must be 0), rest escalated to a human.
- **Audit**: chain **verified**, length 25, 100% action coverage.
- **MTTD**: median 0 s on the simulated clock (stages detected in their injection window).
- **Self-evolution A/B** (1 bounded cycle): FP 38→38, attribution confidence 0.500→0.503 — a small, honest delta by design (bounds + step caps make large swings impossible).

**We lead on recall and catch every stage; precision is deliberately not tuned up** — the per-identity
IsolationForest (contamination 0.05) trades false positives for recall, and the FP-reduction lever is
exactly what the EVOLVE threshold tuner adjusts from analyst feedback over time. This is reported, not hidden.

---

## Self-evolution (the differentiator + a safety story)

Four invariants, enforced in code and unit-tested (`tests/test_evolve.py`):

1. **Bounded** — thresholds ∈ [0.50, 0.80], CARW weight drift ≤ ±0.05/dim, ≤ one step per cycle. *(1000-cycle fuzz test proves it.)*
2. **Reversible** — every cycle writes a versioned config snapshot; one-click rollback.
3. **Audited** — every adaptation is a hash-chained audit entry (same chain as playbooks).
4. **Freezable** — `EVOLVE_ENABLED=false` stops all adaptation instantly; detection keeps running on last-good config.

Mechanisms: **E1** per-cohort threshold tuner · **E2** CARW weight nudger · **E3** baseline refresh with a
poisoning guard (MALICIOUS-verdicted windows excluded) + regression gate (a refresh that stops flagging known
attacks is rejected) · **E4** playbook efficacy ranking · **E5** institutional memory (confirmed incidents
written to `nexus_incidents`; attribution recalls "similar past incident").

---

## Security notes (honest — see `docs/generated/THREATMODEL.md`)

Implemented hygiene: no secrets in code (`.env` git-ignored, `.env.example` committed); parameterized SQL
via SQLAlchemy only; no `eval`/`exec`; `joblib` used only on self-produced model files; Pydantic validation
at API boundaries; hash-chained tamper-**evident** audit log; pinned `requirements.lock.txt`; LLM output is
data, never code (schema-validated, T-IDs post-filtered against the corpus, never selects/gates playbooks).

Limitations (not hidden):
- **No authn/authz** on API/dashboard — out of hackathon scope; production fronts this with SSO + RBAC (and NEXUS would monitor those identities too).
- Playbooks are **simulated**; real EDR/firewall needs signed, least-privilege connectors.
- SQLite chain is tamper-**evident, not tamper-proof** — production anchors chain heads to an external WORM store.
- EVOLVE feedback-poisoning surface mitigated (bounds, caps, operator-attributed audited feedback, poisoning-guarded retrain); full defense adds feedback quorum.
- CORS open for the localhost demo only.

---

## Scaling (swap adapters, not logic)

| Demo component | Interface | Production swap |
|---|---|---|
| SQLite | SQLAlchemy `database_url` | PostgreSQL (+ TimescaleDB for risk history) |
| ChromaDB | `ChromaClient` | pgvector / managed vector DB |
| NetworkX graph | `IdentityGraph` | Neo4j / TigerGraph (>10⁵ identities) |
| Synthetic feed | `Orchestrator.process_event(dict)` | Kafka consumer → same method |
| asyncio | orchestrator cycles | Celery / Temporal workers |
| Streamlit | REST API only | Grafana / React SOC console |
| One NIM model | `LLMClient.complete()` | model router; cache layer already present |

Algorithmic: baselines are O(cohorts) to train, O(1)+O(14) to score; CARW is O(5)/event; LLM fires only above
threshold (cost scales with alerts, not events); EVOLVE cycles are O(feedback). Air-gapped CNI variant runs a
self-hosted NIM container — which is why the OpenAI-compatible + offline-cache design was chosen.

---

## Limitations & provenance

- MTTD uses a **simulated clock** (labelled everywhere).
- Charts (`eval/charts/*.png`) are emitted only if `matplotlib` is installed; `metrics.json` is the source of truth regardless (0 charts in this build — matplotlib not in the pinned env).
- Metrics table above reflects the commit stamped in `metrics.json` (`generated_at` + `git_sha` shown on the dashboard card).

## Layout

`core/` HIDRA (graph, features, CARW) · `agents/` 5 agents + base · `evolve/` self-evolving loop ·
`rag/` ATT&CK ingest/retrieve · `llm/` single NIM/offline client · `playbooks/` + hash-chain audit ·
`api/` FastAPI · `dashboard/` 7-page Streamlit console · `eval/` benchmark harness · `data/` synthetic + scenarios ·
`tests/` full offline suite · `docs/` spec + generated threat model.
