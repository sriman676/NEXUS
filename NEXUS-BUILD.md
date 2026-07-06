# NEXUS-BUILD.md — Master Build Specification
> **Project:** NEXUS — Identity-Anchored Cyber Resilience Platform for Critical National Infrastructure
> **Event:** ET AI Hackathon 2026 · Problem Statement 7 (AI-Driven Cyber Resilience for CNI)
> **Builder:** Claude Code (Opus 4.8) · **Owner:** Sriman Rutvik V, SRM University AP (solo)
> **Companion file:** `CLAUDE.md` (agent rules — read it FIRST, obey it ALWAYS)
> **Deep-dive docs:** `docs/` — HIDRA_ENGINE, AGENTS, PLAYBOOKS, DATA, RAG, API, UI, REQUIREMENTS, PPT_DESIGN. This master doc is the source of truth; each `docs/*.md` expands one subsystem. On any conflict, this file wins and the deviation is logged in `PROGRESS.md`.
> **Demo target:** Fully local run + recorded video. No cloud deployment required.

## Reading order per phase (which doc to open)
Paste-ready per-phase instructions live in `phases/PHASE-00.md … PHASE-10.md` — each names exactly which docs to open. Cross-cutting references: `docs/ORCHESTRATOR.md`, `docs/DB_SCHEMA.md`, `docs/CONFIG.md`, `docs/LLM_LAYER.md`, `docs/TESTING.md`, `docs/EVAL.md`, `docs/EVOLVE.md`, `docs/SECURITY.md`, `docs/SCALABILITY.md`, `docs/TROUBLESHOOTING.md`, `docs/DEMO_SCRIPT.md`.

---

## 0. One-Paragraph Concept (memorize this)

Every existing CNI security stack (SIEM, SOAR, UEBA) treats **identity as one signal among many**. NEXUS inverts this: **identity is the primary correlation axis across all five PS7 areas**. A core engine ("HIDRA Core", derived from the owner's HIDRA research paper) maintains a live identity graph (users, devices, service accounts, API keys) and computes a per-identity risk score. Every anomaly, every MITRE ATT&CK attribution, every containment playbook, every CVE priority, and every digital-twin simulation is gated and weighted by that identity risk score. The innovation claim for judges: *"NEXUS is the first CNI cyber-resilience platform where identity risk acts as the unified correlation signal across detection, attribution, response, vulnerability prioritisation, and simulation."*

---

## 1. PS7 Coverage Map (all five areas — this is deliberate)

| # | PS7 Area | NEXUS Layer | Depth |
|---|---|---|---|
| 1 | Behavioural Anomaly Detection Engine | Anomaly Agent + HIDRA baselines | **Full build** (real ML, real metrics) |
| 2 | APT Campaign Attribution & Prediction | Attribution Agent (RAG over ATT&CK + CERT-In) | **Full build** |
| 3 | Autonomous Incident Response Orchestrator | Response Agent + 5 playbooks + blast-radius gates | **Full build** |
| 4 | Vulnerability Prioritisation | Vuln Agent (CVE × identity-access weighting) | **Functional** (offline CVE snapshot) |
| 5 | Cyber Resilience Digital Twin | Twin Simulator (attack-path replay, what-if) | **Demo-grade** (simulation over the identity graph, not a network emulator) |
| + | (beyond the brief) Self-improvement | **Layer 6: EVOLVE** — bounded, audited self-evolving loop (`docs/EVOLVE.md`) | **Full build** — the second headline innovation |

Depth tiers are intentional: judges reward one deep, measurable core (areas 1–3) over five shallow ones. Areas 4–5 must WORK and demo cleanly but do not need production sophistication.

---

## 2. Architecture

```
                        ┌─────────────────────────────────────────┐
                        │              Streamlit SOC UI            │
                        │  (6 pages, dark theme, live via FastAPI)  │
                        └───────────────────┬─────────────────────┘
                                            │ REST (localhost:8000)
                        ┌───────────────────┴─────────────────────┐
                        │               FastAPI Backend            │
                        │ routers: identities, alerts, attribution, │
                        │ response, vulns, twin                     │
                        └───────────────────┬─────────────────────┘
              ┌─────────────┬───────────────┼───────────────┬──────────────┐
              ▼             ▼               ▼               ▼              ▼
     [1] Anomaly     [2] Attribution  [3] Response    [4] Vuln       [5] Digital
         Agent           Agent            Agent          Agent           Twin
              ▲             ▲               ▲               │              │
              └──────── [6] EVOLVE loop ◄── analyst feedback + outcomes ───┘
                        (bounded · versioned · audited · freezable)
              │             │               │               │              │
              └─────────────┴───────┬───────┴───────────────┴──────────────┘
                                    ▼
                        ┌─────────────────────────┐
                        │     HIDRA CORE ENGINE    │
                        │ • Identity Graph (NetworkX)
                        │ • 14-feature behaviour vector
                        │ • IsolationForest per-cohort baselines
                        │ • Dynamic Risk Scorer (context-weighted)
                        └───────────┬─────────────┘
              ┌─────────────────────┼──────────────────────┐
              ▼                     ▼                      ▼
      SQLite (state,         ChromaDB (RAG:          LLM Layer
      events, audit log)     ATT&CK, CERT-In,        (NVIDIA NIM online /
                             playbook docs)          cached-fixture offline)
```

### 2.1 Deliberate changes from the June 2026 NEXUS spec (the "merge")
1. **PostgreSQL → SQLite.** Zero-setup local demo; one file, no service. Schema unchanged in spirit.
2. **LangGraph → custom async orchestrator** (`core/orchestrator.py`, plain Python). Removes version-churn risk; agents are classes with `async run(event) -> AgentResult`. Pipeline order is deterministic: Anomaly → (if score ≥ threshold) Attribution → Response-recommendation → Vuln-context enrichment. Twin runs on demand.
3. **Claude API → NVIDIA NIM** via the OpenAI-compatible client, with a **hard offline fallback** (§6). The demo must never depend on network.
4. Everything else (identity-anchored concept, 14-feature vector, dynamic risk scorer, 5 playbooks, blast-radius gating, 6-page dashboard, CICIDS2017 + synthetic data) is retained from the June spec.

---

## 3. Repository Layout

```
nexus/
├── CLAUDE.md
├── NEXUS-BUILD.md              # this file
├── README.md                   # written in Phase 9
├── requirements.txt
├── .env.example
├── config.py                   # pydantic-settings; DEMO_MODE, NIM settings, thresholds
├── main.py                     # FastAPI app factory
├── core/
│   ├── identity_graph.py       # NetworkX graph: identities, devices, assets, edges
│   ├── features.py             # 14-feature extraction from event stream
│   ├── baseline.py             # per-cohort IsolationForest training + persistence (joblib)
│   ├── risk_scorer.py          # dynamic context-weighted identity risk score
│   └── orchestrator.py         # async pipeline wiring the 5 agents
├── agents/
│   ├── base.py                 # AgentResult dataclass, audit hook
│   ├── anomaly_agent.py
│   ├── attribution_agent.py
│   ├── response_agent.py
│   ├── vuln_agent.py
│   └── twin_agent.py
├── llm/
│   ├── client.py               # NIM online / fixture offline, single call point
│   └── prompts.py              # all system prompts (verbatim from §7)
├── rag/
│   ├── ingest.py               # build ChromaDB collections
│   └── retrieve.py
├── playbooks/
│   ├── definitions.py          # 5 playbooks as data (steps, blast radius, gates)
│   └── executor.py             # simulated execution + immutable audit log
├── data/
│   ├── synthetic.py            # deterministic (seeded) identity-log generator
│   ├── cicids_loader.py        # optional real-dataset loader (graceful skip)
│   ├── attack_scenarios.py     # scripted APT replay: "Operation SILENT VAULT"
│   └── fixtures/
│       ├── llm_cache.json      # canned LLM responses for offline mode
│       ├── cve_snapshot.json   # ~150 curated real CVEs (committed)
│       └── certin_advisories/  # owner-collected .txt/.md advisories (may be empty)
├── db/
│   ├── models.py               # SQLAlchemy models
│   └── session.py
├── api/routers/                # identities.py alerts.py attribution.py response.py vulns.py twin.py
├── dashboard/
│   ├── app.py                  # Streamlit multipage entry
│   └── pages/                  # 1_Overview … 6_Digital_Twin
├── eval/
│   ├── run_benchmarks.py       # produces metrics.json + charts
│   └── report_template.md
├── scripts/
│   ├── setup_demo.py           # one command: DB init → RAG ingest → data seed → baselines
│   └── record_llm_cache.py     # runs demo scenario online once, writes llm_cache.json
└── tests/                      # pytest per phase (see gates)
```

---

## 4. HIDRA Core Engine (the differentiator — build this with maximum care)

### 4.1 Identity Graph
- Nodes: `user`, `device`, `service_account`, `api_key`, `asset` (servers/DBs). Attributes: `criticality (1-5)`, `department`, `privileges` list.
- Edges: `logs_into`, `owns`, `accesses`, `can_reach` (network adjacency). Directed, NetworkX `DiGraph`.
- Seeded topology for demo: ~60 users, 40 devices, 12 service accounts, 8 API keys, 20 assets (3 crown-jewel: `EXAM_DB`, `SCADA_GW`, `AD_DC01` — themed on the PS7 CBSE/CNI context).

### 4.2 14-Feature Behaviour Vector (per identity, per 5-min window)
1 login_count, 2 failed_login_ratio, 3 unique_src_ips, 4 geo_velocity_flag, 5 off_hours_ratio, 6 bytes_out_zscore, 7 bytes_in_zscore, 8 unique_dst_assets, 9 privilege_use_count, 10 new_process_count, 11 lateral_movement_edges (new `can_reach` traversals), 12 sensitive_asset_touches, 13 session_duration_zscore, 14 command_entropy (Shannon entropy over command tokens).

### 4.3 Baselines
- IsolationForest per **cohort** (department × role), not per individual — avoids cold-start and is defensible. `contamination=0.02`, seeded.
- Trained on 7 simulated "clean days" of synthetic logs at `setup_demo.py` time; persisted with joblib.

### 4.4 Dynamic Risk Scorer
`risk(identity) = σ( w_a·anomaly + w_p·privilege_scope + w_c·max_reachable_criticality + w_t·active_campaign_boost + w_h·history_decay )`
- Weights are **context-shifting**: when the Attribution Agent confirms an active campaign, `w_t` and `w_a` increase for identities matching the campaign's targeted TTP surface (config-driven weight profiles: `NORMAL`, `ELEVATED`, `CAMPAIGN_ACTIVE`). This is the "dynamic risk scorer" innovation — implement it as a clean, testable weight-profile switch. Do NOT market it with physics terminology in code or docs; call it **Context-Adaptive Risk Weighting (CARW)**.
- Score ∈ [0,100]; thresholds: ≥70 CRITICAL, 40–69 ELEVATED, <40 NORMAL.

---

## 5. The Five Agents

All agents subclass `agents/base.py`, return `AgentResult(agent, verdict, confidence, evidence[], llm_used: bool)`, and write to the immutable audit log (append-only SQLite table with SHA-256 hash chain: each row stores `hash(prev_hash + row_json)` — cheap, demoable "tamper-evident audit").

### 5.1 Anomaly Agent (no LLM — pure ML, this is a selling point)
Input: event window → features → IsolationForest score → risk delta via HIDRA. Output: alert with per-feature contribution (use decision-path or simple z-score attribution for explainability). Emits to orchestrator when anomaly_score ≥ threshold.

### 5.2 Attribution Agent (RAG + LLM)
1. Collect the last N alerts for the flagged identity cluster.
2. Retrieve top-k (k=6) chunks from ChromaDB collections `attck_techniques` and `certin_advisories`.
3. LLM maps alert evidence → ATT&CK technique IDs (must cite T-numbers present in retrieved chunks ONLY — enforce by post-validating T-IDs against the corpus; drop any T-ID not found), names a candidate campaign stage (Initial Access → … → Exfiltration), and predicts the most likely next technique.
4. Output: technique list w/ confidence, kill-chain stage, predicted next move, defensive recommendation.

### 5.3 Response Agent (playbooks + gating; LLM only for the human-readable incident summary)
Five playbooks (data-defined in `playbooks/definitions.py`):
`PB-1 revoke_credentials`, `PB-2 isolate_endpoint`, `PB-3 block_ip_range`, `PB-4 snapshot_and_quarantine_vm`, `PB-5 disable_service_account`.
- Each step is **simulated** (state change in DB + log line) — never claim real EDR integration; the audit trail and gating logic are the demo.
- **Blast-radius gate:** each playbook has `blast_radius (1-5)`. Auto-execute iff `risk ≥ 70 AND blast_radius ≤ 2`. Otherwise create a HUMAN-APPROVAL item surfaced in the dashboard with one-click approve/deny. This gate is a judging-criteria magnet (auditability + human oversight) — make it visually obvious.

### 5.4 Vuln Agent
- Load `cve_snapshot.json` (committed fixture: curate ~150 REAL CVEs relevant to Windows AD, OT/SCADA, web stacks — pull real IDs/CVSS from NVD while you have network during BUILD time; if network is unavailable at build time, generate the file structure and mark `TODO(owner): populate from NVD export` — never invent CVE IDs).
- Priority score = `CVSS_normalised × asset_criticality × max_identity_risk_with_access` (the identity term is the novel bit — a medium CVE on a box reachable by a CRITICAL-risk identity outranks a high CVE on an isolated box). Output: dynamic ranked remediation queue.

### 5.5 Digital Twin Agent
- Operates on a **copy** of the identity graph. Given (entry_identity, target_asset), enumerates attack paths (NetworkX simple paths, capped depth 6), scores each path by cumulative edge ease × identity risk, and simulates the effect of a proposed control (e.g., "disable svc_backup") by re-running path enumeration and showing Δ in reachable crown jewels. Renders as an interactive graph (pyvis or Plotly network — pick whichever renders reliably in Streamlit; verify at build time).

---

## 6. LLM Layer — NVIDIA NIM online, fixtures offline (CRITICAL for demo reliability)

Single call point: `llm/client.py :: complete(prompt_key, variables) -> str`.

- **Online mode** (`DEMO_MODE=online`, `NVIDIA_API_KEY` set): use the `openai` Python SDK with a custom `base_url` pointing at NVIDIA's NIM endpoint. ⚠️ VERIFY at build time from current NVIDIA docs (build.nvidia.com): the exact base URL (believed to be `https://integrate.api.nvidia.com/v1` — confirm), and pick a currently-listed instruct model; put the model string in `.env` as `NIM_MODEL`, never hardcode. If docs disagree with this spec, docs win.
- **Offline mode** (`DEMO_MODE=offline`, the default): look up the response in `data/fixtures/llm_cache.json` keyed by `sha256(prompt_key + canonical_json(variables))`. Cache miss → return a clearly-labelled deterministic template response (never crash, never block the UI).
- `scripts/record_llm_cache.py`: runs the full demo scenario once in online mode and records every response into the cache. Owner runs this once before recording the video; the video itself runs offline.
- Timeout 20s, one retry, then fall back to cache/template even in online mode.

---

## 7. LLM System Prompts (implement verbatim in `llm/prompts.py`)

**ATTRIBUTION_SYSTEM:**
"You are the attribution analyst inside NEXUS, a cyber-resilience platform. You receive (a) alert evidence for one identity cluster and (b) retrieved reference chunks from MITRE ATT&CK and CERT-In advisories. Rules: cite ONLY technique IDs that literally appear in the retrieved chunks; if evidence is insufficient, say so and lower confidence; output strict JSON matching the provided schema; never invent campaign names — use 'UNATTRIBUTED-CAMPAIGN-<n>' unless a retrieved chunk names one."

**INCIDENT_SUMMARY_SYSTEM:**
"You write a 5-sentence incident summary for a SOC lead: what happened, which identities/assets, attributed techniques, actions taken automatically, actions awaiting approval. Plain language, no speculation beyond provided facts, strict JSON: {summary, severity, recommended_next_step}."

**TWIN_EXPLAIN_SYSTEM:**
"Explain in ≤4 sentences why the given attack path is dangerous and what the simulated control change achieves, using only the provided path and graph facts."

All LLM outputs are parsed with a tolerant JSON parser (strip fences, retry-with-repair once, then fall back to template).

---

## 8. Data & Corpora

### 8.1 Synthetic identity logs (primary, always available)
`data/synthetic.py`, seeded RNG (`seed=42`). Generates: 7 clean days for baseline training + 1 "attack day". Event schema: `{ts, identity_id, device_id, event_type, src_ip, dst_asset, bytes_in, bytes_out, process, command, success}`.

### 8.2 Scripted attack: **Operation SILENT VAULT** (`data/attack_scenarios.py`)
A 6-stage APT replay themed on the PS7 education-infrastructure incident: (1) password spray on 5 users → (2) success on `u_priya_hr` → (3) off-hours privilege use + new device → (4) lateral movement to `svc_backup` → (5) touches `EXAM_DB` → (6) staged exfil (bytes_out spike). Each stage maps to real ATT&CK techniques (T1110, T1078, T1021, T1005, T1041 — VERIFY these five IDs against the ingested ATT&CK corpus at build time; correct if wrong). Injected on the attack day at deterministic timestamps so the demo is perfectly repeatable.

### 8.3 CICIDS2017 (optional garnish)
`cicids_loader.py` loads owner-downloaded CSVs from `data/raw/cicids2017/` if present; used ONLY as an extra benchmark table in `eval/`. If absent, skip silently with a log line. Never block on it.

### 8.4 RAG corpora
- **MITRE ATT&CK:** download the enterprise ATT&CK STIX bundle from the official `mitre-attack/attack-stix-data` GitHub repository at build time (VERIFY the repo/path exists; it is the canonical distribution as of early 2026). Parse technique objects → chunks `{id, name, description, tactics}` → ChromaDB collection `attck_techniques`. If download fails, fall back to a committed subset of ~40 techniques (create it during build while network is available).
- **CERT-In advisories:** ingest whatever files the owner places in `data/fixtures/certin_advisories/`. TODO(owner): collect 10–20 advisories from cert-in.org.in. Pipeline must work with the folder empty.

---

## 9. API (FastAPI, port 8000) — minimum surface

`GET /identities` (+risk), `GET /identities/{id}` (graph neighborhood + risk breakdown), `GET /alerts`, `POST /simulate/attack` (replays SILENT VAULT), `GET /attribution/{alert_cluster_id}`, `GET /response/pending`, `POST /response/{item_id}/approve|deny`, `GET /audit` (hash-chain verified flag), `GET /vulns/queue`, `POST /twin/simulate {entry_identity, target_asset, control_change?}`, `GET /metrics` (from eval run). All responses Pydantic-modelled. CORS open for localhost.

---

## 10. Dashboard (Streamlit, 7 pages, dark cyber theme: bg `#0A0E2A`, accent `#00D4FF`, threat `#FF3B3B`)

1. **Overview** — KPI row (identities monitored, active alerts, MTTD from eval, pending approvals), live risk-tier donut, campaign banner when CAMPAIGN_ACTIVE.
2. **Identity Risk** — sortable table + drill-down: risk score breakdown (the 5 CARW terms as a bar), 14-feature radar/bar for latest window, graph neighborhood view.
3. **Alerts & Anomalies** — timeline, per-feature contribution chart per alert.
4. **Attribution** — kill-chain stage tracker (visual pipeline), technique cards with citations to retrieved chunks, "predicted next move" callout.
5. **Response & Audit** — pending human approvals (approve/deny buttons hitting the API), executed playbook log, hash-chain verification badge ("Audit chain: VERIFIED ✅").
6. **Digital Twin** — pick entry identity + target asset → path graph render → apply control change → before/after reachability comparison.
7. **Evolution** — self-evolving loop status, adaptation timeline, threshold/weight drift charts, run-cycle / freeze / rollback controls (`docs/EVOLVE.md` §5).

The money shot for the video: press "Replay Attack" on Overview → watch alerts cascade → risk score of `u_priya_hr` climb → attribution card appear → PB-1 auto-execute (blast radius 1) → PB-2 wait for human approval → approve → audit chain grows.

---

## 11. Evaluation Harness (`eval/run_benchmarks.py`) — judges' Evaluation Focus mapped

| PS7 Evaluation Focus | NEXUS metric produced |
|---|---|
| Anomaly detection rate + FPR | Precision/recall/FPR on labelled attack-day windows (labels come from scenario injection) |
| APT attribution accuracy at technique level | % of injected-stage techniques correctly attributed (vs the scenario's ground-truth T-IDs) |
| Response automation coverage | % of playbook steps executable autonomously vs gated |
| MTTD/MTTR improvement | Simulated: detection timestamp − injection timestamp per stage; compare vs a naive threshold-only baseline detector included in eval |
| Auditability | Hash-chain verification pass + 100% action coverage in audit table |

Outputs `eval/metrics.json` + PNG charts; dashboard Overview reads it. **All numbers on slides/README must come from this harness — never typed by hand.**

---

## 12. Build Phases (execute ONE per Claude Code instruction; gates in CLAUDE.md)

| Phase | Deliverable | Exit criteria |
|---|---|---|
| P0 | Scaffold, config, .env.example, requirements, empty tests pass | `pytest -q` green; `python -c "import main"` ok |
| P1 | db/models, synthetic generator, SILENT VAULT scenario | `pytest tests/test_data.py`; attack day contains 6 stages at fixed ts |
| P2 | HIDRA core: graph, features, baselines, CARW scorer | unit tests: feature vector shape=14; risk monotonicity tests; profile-switch test |
| P3 | RAG ingest + retrieve (ATT&CK + advisories) | query "password spray" returns a chunk containing a brute-force technique |
| P4 | llm/client (NIM + offline cache) + prompts | offline mode returns cached/template for every prompt_key; online path unit-mocked |
| P5 | Agents 1–3 + orchestrator + playbooks + audit chain | scenario replay: ≥4 of 6 stages alerted; PB gating behaves per §5.3; chain verifies |
| P6 | Agents 4–5 (vuln queue, twin) | vuln ranking test (identity term changes order); twin before/after path-count test |
| P7 | FastAPI routers | `curl` smoke script for every endpoint returns 200 + valid JSON |
| P8 | Streamlit 6 pages | manual check: full money-shot flow works offline end-to-end |
| P9 | **EVOLVE self-evolving loop** (mechanisms E1–E5, feedback UI, page 7, A/B beat) | bounds fuzz + poisoning guard tests green; A→cycle→B works offline |
| P10 | eval harness (+ --compare-evolution), README with real metrics, Mermaid diagram, threat model, release tag | metrics.json exists; clean-venv quickstart verified; full offline dry run |

Setup for the owner after P10:
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # optional: add NVIDIA_API_KEY, set DEMO_MODE=online
python scripts/setup_demo.py
uvicorn main:app --port 8000            # terminal 1
streamlit run dashboard/app.py          # terminal 2
```

---

## 13. Demo Video Shot List (owner records; ~3 min)

1. (0:00) Problem: 15s — CERT-In incident volume, weeks-to-detect framing.
2. (0:15) Concept slide: identity as the correlation axis.
3. (0:35) Dashboard Overview → press **Replay Attack**.
4. (0:50) Alerts page: anomaly cascade, feature contributions.
5. (1:15) Identity Risk: `u_priya_hr` risk climbing, CARW breakdown, weight profile flips to CAMPAIGN_ACTIVE.
6. (1:40) Attribution: kill chain fills, technique cards with citations, predicted next move.
7. (2:05) Response: auto-executed PB-1, approve PB-2, audit chain VERIFIED badge.
8. (2:25) Twin: simulate disabling `svc_backup`, before/after crown-jewel reachability.
9. (2:45) **Self-evolution beat**: mark FPs + confirm attribution → run evolution cycle → replay variant B → fewer FPs, faster attribution with past-incident citation (full runbook: `docs/DEMO_SCRIPT.md`).
10. (3:20) Metrics slide from `metrics.json` incl. evolution A/B delta. Close on the double innovation claim: identity as the engine + provably-safe self-improvement.

## 14. Judging Criteria Mapping

- **Innovation 25%** → identity-anchored correlation + CARW + identity-weighted CVE ranking + bounded self-evolving loop with institutional RAG memory (four nameable novelties).
- **Business Impact 25%** → MTTD/MTTR eval numbers + CNI framing (crown-jewel assets named after the PS7 incidents).
- **Technical Excellence 20%** → real ML with real metrics, RAG with citation enforcement, hash-chain audit, offline-resilient architecture.
- **Scalability 15%** → README section: cohort-based baselines scale O(cohorts) not O(identities); ChromaDB/SQLite swap notes for Postgres/pgvector.
- **UX 15%** → 6-page SOC dashboard, one-click approvals, money-shot flow.

## 15. Owner TODO list (things Claude Code must NOT fabricate)

- `TODO(owner)`: CERT-In advisories into `data/fixtures/certin_advisories/`.
- `TODO(owner)`: CICIDS2017 CSVs (optional) into `data/raw/cicids2017/`.
- `TODO(owner)`: `NVIDIA_API_KEY` + `NIM_MODEL` in `.env`; run `scripts/record_llm_cache.py` once online.
- `TODO(owner)`: verify submission deadline and trim P6/P8 polish if time-boxed.
- `TODO(owner)`: 12-slide deck — reuse the June PPT design brief (navy `#0A0E2A` / electric blue palette); replace all placeholder metrics with `eval/metrics.json` values.
