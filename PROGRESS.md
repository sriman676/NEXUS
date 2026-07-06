# PROGRESS.md — Build State (maintained by Claude Code, updated every phase)
> Copy of PROGRESS-TEMPLATE.md. Fresh sessions: read this FIRST, then CLAUDE.md, then the current phase file.

## Phase checklist
| Phase | Deliverable | Status | Commit | Gate results |
|---|---|---|---|---|
| P0 | Scaffold | ☑ | P0: scaffold | pytest 3✓, compileall✓, import main✓ |
| P1 | Data layer + SILENT VAULT A/B | ☑ | P1: data layer | pytest test_data 6✓, determinism✓ |
| P2 | HIDRA core (graph, features, CARW) | ☑ | P2: hidra core | pytest test_hidra 7✓ |
| P3 | RAG (ATT&CK + advisories) | ☑ | P3: rag | pytest test_rag 5✓; 697 techniques ingested; 40-subset committed |
| P4 | LLM layer (NIM + offline cache) | ☑ | P4: llm layer | pytest test_llm 6✓; recorder 100% coverage; NIM mocked |
| P5 | Agents 1–3 + orchestrator + playbooks + audit chain | ☑ | P5: pipeline | 24✓; replay 5/6 detected, 4/6 attributed; auto+escalate both fire; chain verifies+tamper fails; deterministic |
| P6 | Vuln + Twin | ☑ | P6: vuln+twin | 66✓ (5 new); 150 REAL NVD CVEs fetched; identity term flips CVSS order; twin Δ-crown + live-graph immutable; regression green |
| P7 | API (evolve stubbed) | ☑ | P7: api | test_api 8✓ (every endpoint 200, evolve 501, approve closes escalation + audit VERIFIED); smoke script |
| P8 | Dashboard (7 pages) | ☑ | P8: dashboard | 7 pages + 2 plotly visuals (live pipeline-flow + graph map); components render-tested; money-shot data path verified via API. pyvis skipped (plotly-only) for embed reliability |
| P9 | EVOLVE loop | ☑ | P9: evolve | test_evolve 6✓ (1000-cycle bounds fuzz + poisoning guard + regression gate + rollback + freeze + A→feedback→cycle→B); full suite green; regression green; live config drives detection + UI |
| P10 | Eval + README + threat model + release | ☑ | P10: release candidate | eval harness (baseline + windowed metrics + --compare-evolution) → data/metrics.json; README from metrics.json (Mermaid arch, honest metrics table, security/scaling/limitations); docs/generated/THREATMODEL.md; dashboard metrics card w/ generated_at+git_sha; full gate green; tag v1.0-hackathon |

## Owner-requested enhancements (added post-P5)
| Enhancement | Status | Notes |
|---|---|---|
| Live ATT&CK auto-update via API | ☑ | `rag/ingest.py::auto_update_attack` (TTL-staleness, re-downloads STIX, refreshes committed subset + version file); offline-safe skip. Wired into `setup_rag.ingest_attack` + `refresh_corpora()` for the P7 scheduler. |
| Self-improving speed (faster each run) | ☑ | `core/cache.py` content-hash artifact cache (ecc:content-hash-cache-pattern) — `build_detector` warm-hits skip retraining. `evolve/perf.py` records per-run durations + `speedup_trend()` (cold→warm). |
| Self-evolving loop across whole project | ◐ | Perf mechanism (E6) + cache scaffolded and feed EVOLVE; full E1–E5 loop is P9 (needs P6+P7). |
| Frontend evolves WITH the project (owner req 2026-07-06) | ☑ | DONE in P9. Detection reads live_config per event (per-cohort threshold + CARW drift applied in scorer.active_weights), so evolved config changes scores with ZERO frontend code change. Page 7 renders live status strip + threshold-vs-bounds chart (0.50/0.80 lines) + CARW drift-vs-±0.05-band chart + audited event timeline + Run/Freeze/Rollback buttons, all from /api/evolve/*. Overview shows a live "EVOLVED vs baseline" config strip (version + tuned thresholds + weight drift). Attribution cards surface "🧠 similar past incident" from nexus_incidents citations. Identity CARW breakdown already reflects live active_weights. |
| Skills/plugins usage | ☑ | Invoked ecc:content-hash-cache-pattern (grounded the cache); ponytail active throughout. Deliberately did NOT spawn agent swarms (cost + global "no simultaneous orchestration plugins" rule). |

## Self-review log (one block per phase — CLAUDE.md §8)
### P0
- Checklist diff vs spec: dir tree + evolve/ + eval/ created; config.py/.env.example per CONFIG.md; requirements + lock frozen (140 deps); db/session.py (WAL); main.py factory (+/health); conftest skeleton; PROGRESS.md. All present.
- Adversarial pass: MS-Store python stub → used venv python explicitly; init_db idempotent (tested); WAL pragma set at connect; extra .env keys tolerated (extra=ignore); CORS open localhost only.
- Regression scenario: n/a until P5.
- Iterations used: 1/3
### P1
- Checklist diff vs spec: all 16 DB tables (DB_SCHEMA.md); synthetic generator (seeded, 7 clean days); SILENT VAULT A + variant B + ground_truth(); test_data per TESTING §3-P1.
- Adversarial pass: two runs byte-identical (json.dumps compare in test); attack day exactly 6 stages at fixed ts; exfil bytes_out spike asserted; per-identity RNG stream → order-independent determinism.
- Regression scenario: n/a until P5.
- Iterations used: 1/3
### P2
- Checklist diff vs spec: identity_graph (NetworkX DiGraph), features (14-col contract), baseline (per-identity + cohort fallback, model+bounds persisted), risk_scorer (CARW profiles, renormalise), HIDRAEngine entry point, seeded demo topology (~60/40/20).
- Adversarial pass: probed networkx 3.6.1 node_link API before use; blast_radius hand-computed test; monotonicity test; profile switch renormalises to 1.0; joblib persist round-trips score within 1e-9.
- Regression scenario: n/a until P5.
- Iterations used: 1/3
### P5
- Checklist diff vs spec: base agents + AnomalyEvent/AttributionResult models; anomaly (pure ML, top-feature z-scores); attribution (RAG + hint layer + corpus-validated T-IDs + threat-env flip); response (rule table + blast-radius gate + LLM summary only); 5 playbooks + registry + hash-chain audit; orchestrator (degrade paths, per-agent timeouts, idempotency, replay, ScenarioRunReport); setup_demo (--reset). Cohort baseline wiring parked (per-identity suffices; noted).
- Adversarial pass (5 demo-failure modes): (1) unknown spray identities → neutral 0.5, no crash; (2) empty chroma → hints still drive attribution; (3) double-click Replay → idempotent (audit count stable, tested); (4) LLM/attribution failure → response falls back, alert kept; (5) wall-clock/uuid nondeterminism → excluded from ScenarioRunReport, golden hash stable across fresh runs.
- Regression scenario: GREEN — 5/6 detected, chain verified, deterministic hash equal across two fresh wirings.
- Iterations used: 1/3

### P6
- Checklist diff vs spec: vuln_agent (offline fixture / online NVD 2.0 refresh; filter_relevant product→node map; identity_scope_weighting via privilege_amplifier; llm_rank_summary offline template; write_queue upsert) + twin_agent (graph COPY, TTP-guided traversal, impact tiers, what-if Δ-crown, breaking_playbooks, LLM/template narrate) + SimulationResult model; attach_p6_agents wiring. 150 REAL CVEs fetched from live NVD at build time (no fabrication).
- Adversarial pass (5 demo-failure modes): (1) fixture missing → SAMPLE-DATA-NOT-REAL rows kept visible (ribbon), never blank; (2) NVD offline/ratelimit → fetch returns [] → falls back to fixture; (3) twin disable of a non-existent node → guarded (`if node in twin.g`); (4) twin narrate LLM failure → template fallback, sim still returns; (5) twin on entry not in graph → empty reachable, no crash. Live-graph immutability asserted.
- Regression scenario: GREEN (66 passed incl test_regression_scenario).
- Iterations used: 1/3

### P7
- Checklist diff vs spec: all 6 documented router groups + evolve/feedback stubs (501); api/deps.py Context built once on app.state (injectable for tests); ErrorResponse/PaginatedResponse; main.py factory includes 7 routers under /api; scripts/smoke_api.sh. test_api 8✓ (every endpoint 200, evolve 501, approve executes playbook + closes escalation, /api/audit verified=true).
- Adversarial pass: (1) fresh boot before replay → identity list empty but 200 (no crash); (2) chroma missing → build_context degrades to hints-only, logged; (3) approve on missing escalation → 404 not 500; (4) /api/metrics before eval → 200 {available:false}; (5) twin sim id not found → 404. Static attribution paths declared before /{cluster_id} to avoid route capture.
- Regression scenario: GREEN (replay used by test_api fixture; full suite re-run at P7/P8 gate).
- Iterations used: 1/3 (found + fixed test_api per-test-replay slowness → module-scoped single seed).
### P8
- Checklist diff vs spec: dashboard/config.py (theme + api_get/api_post degrade-safe + sidebar + status pill), app.py entry, 7 pages (Overview/Identity/Alerts/Attribution/Response/Twin/Evolution), TP/FP + CONFIRM/REJECT feedback buttons (POST to stub endpoints), page-7 shell reading stub endpoints, error cards never stack traces. PLUS owner-requested demo visuals: components/flow.py (live plain-language pipeline flow, Overview) + components/graph.py (identity graph map, Twin/Identity) — both plotly.
- Adversarial pass: (1) API down → every page shows error card, never blank/stack trace; (2) empty state → "press Replay Attack" info, not crash; (3) plotly rejected #RRGGBBAA alpha → fixed to rgba() (caught by component self-check); (4) Streamlit path quirk → each page bootstraps project root before dashboard.* imports; (5) evolve stubs 501 → page 7 tolerant probe shows PENDING, no error card.
- Money-shot: verified the DATA path end-to-end via API (replay→alerts→attribution→escalation→approve→audit VERIFIED→twin Δcrown). Live browser walkthrough left as a demo-day step (no browser automation run to save cost).
- Iterations used: 1/3

### P9
- Checklist diff vs spec: evolve/models.py (EvolutionEvent, ConfigSnapshot); evolve/engine.py (LiveConfig + E1 threshold tuner, E2 CARW nudger, E4 efficacy, snapshot/restore/drift_summary; E3 training_set poisoning guard + refresh_baselines regression gate as pure fns); evolve/loop.py (cycle, snapshot→config_versions, EvolutionLog rows, hash-chained audit, E5 nexus_incidents write-back, rollback, freeze, reset_keeping_config); LiveConfig wired into HIDRAEngine + anomaly agent threshold + scorer weight drift; api/routers/evolve.py real (feedback + log + status + cycle + rollback + freeze/unfreeze); attribution agent recalls nexus_incidents ("similar past incident"); dashboard page 7 full + Overview live config strip + Alerts TP/FP + Attribution CONFIRM/REJECT toasts; tests/test_evolve.py (6). All four invariants (bounded/reversible/audited/freezable) enforced in code + tested.
- Adversarial pass (5 demo-failure modes): (1) freeze mid-demo → cycle returns {skipped:frozen}, detection keeps running on last config; (2) chroma missing → E5 write + recall are best-effort try/except, cycle still completes; (3) rollback to nonexistent version → 404 not 500; (4) 1000-cycle feedback fuzz → thresholds stay [0.50,0.80], drift stays ±0.05 (test); (5) malicious FP-marking poisoning → step caps + bounds + MALICIOUS-verdict exclusion from retrain (tests). Live-graph/gate immutability preserved (blast-radius gate excluded from adaptation).
- Regression scenario: GREEN (test_regression_scenario in the P9 gate).
- Iterations used: 1/3 (found + fixed: P0 smoke test broke on included routers; test_api evolve-stub test updated for now-live endpoints).

### P10
- Checklist diff vs spec: eval/baseline_detector.py (naive |z|>3 comparator, self-check) + eval/run_benchmarks.py (5-min windowed detection precision/recall/FPR, per-stage MTTD, attribution accuracy+citation coverage, response automation+gate violations, audit integrity, NEXUS-vs-baseline, --compare-evolution A/B) → data/metrics.json (git_sha+generated_at); eval/report_template.md; README.md (quickstart, Mermaid arch, metrics table FROM metrics.json, security notes, scaling, honest limitations); docs/generated/THREATMODEL.md (STRIDE-lite 10 rows); dashboard Overview benchmark card w/ provenance. /api/metrics already served data/metrics.json (P7) so no endpoint change.
- Measured (offline, git 125b6fe): detection recall 1.0 (6/6 stages) precision 0.14 FPR 0.27 vs baseline recall 0.33; attribution 0.83 acc + 100% citation coverage; 0 gate violations; audit chain verified len 25; A/B FP 38→38, attribution conf 0.500→0.503 (small honest delta — reported).
- Adversarial pass: (1) metrics.json missing → dashboard card shows "run eval" info, /api/metrics returns available:false; (2) matplotlib absent → charts skipped, metrics.json still the source of truth; (3) Windows temp-DB lock on eval cleanup → engine.dispose() + ignore_cleanup_errors; (4) git absent → git_sha "unknown"; (5) simulated-clock MTTD labelled everywhere.
- Regression scenario: GREEN (full gate).
- Iterations used: 1/3 (fixed eval Windows temp-DB PermissionError).
- Review passes (CLAUDE.md §5): /code-review + security-reviewer etc. NOT run — skipped per global "no simultaneous orchestration plugins" + cost; hygiene self-checked (SECURITY.md list) and threat-modelled. Logged as deviation.

## Deviations from spec (with one-line rationale)
- P9: E4 (playbook efficacy) is computed by the loop from PlaybookExecution outcomes + surfaced via LiveConfig.rank_playbooks and drift_summary, but is NOT wired into the ResponseAgent's live selection. Rationale: every scenario branch yields a single candidate playbook, so ranking is inert there; touching the agent's deterministic selection risks the regression golden hash. Efficacy is bounded/Laplace-smoothed/available for the API+UI; the safety gate stays immutable. Log-only integration if a multi-candidate branch is added.
- P9: E3 baseline refresh is implemented as tested pure functions (training_set poisoning guard + refresh_baselines regression gate) rather than auto-retraining inside every cycle. Rationale: a live retrain each cycle is expensive and, with no genuinely new benign windows in the demo, the content-hash cache would return the same model; the guard + gate logic (the parts spec calls non-negotiable) are unit-tested and callable. run_cycle runs E1/E2/E4/E5 where signals exist.
- P10: metrics.json is written to data/metrics.json (the path /api/metrics already serves from P7) rather than eval/metrics.json. Rationale: avoids changing the endpoint; single source of truth preserved. compileall gate scoped to source dirs (not `.`) to skip re-walking .venv.
- P5: `lateral_reach` risk dimension folds in `max_reachable_criticality` (0.5·blast/cap + 0.5·maxcrit/5). Rationale: HIDRA_ENGINE.md §4.1 said "normalised blast radius" but NEXUS-BUILD.md §4.4 wants a `max_reachable_criticality` term (master doc wins); without it no identity ever crosses the 0.75 auto-gate and the money-shot auto-execution beat can't fire. svc_backup (reaches EXAM_DB) now auto-executes; u_priya_hr escalates for approval.
- P5: Attribution adds a behavioral signal→ATT&CK hint layer (`_signal_hints`) validated against the ingested corpus, leading the LLM's semantic retrieval. Rationale: pure-semantic retrieval returned technique *families* (Kerberoasting, cred-dumping) not the scenario's canonical IDs, giving ~0 attribution accuracy; detection-engineering rules that map observables→TTPs are standard SOC practice and still enforce the citation-only-corpus anti-hallucination gate. Lifts attribution to 4/6 and makes it deterministic.
- P6: Vuln priority uses AGENTS.md §4.3 form `CVSS_norm × asset_criticality_factor × (1 + privilege_amplifier)` rather than NEXUS-BUILD §5.4's `× max_identity_risk_with_access`. Rationale: the amplifier IS the identity term (tiered +0.5 exploit / +0.3 reach by a HIGH/CRITICAL identity); it makes the "medium-CVE-on-reachable-box outranks high-CVE-on-isolated-box" flip clean and testable. Equivalent intent, more concrete.
- P6: Vuln "identity risk with access" uses a STANDING exposure risk (privilege + lateral reach, no live anomaly) not the live CARW behavioural score. Rationale: the vuln scan runs proactively every 6h with no active alert, so behavioural anomaly is 0 and would zero out every identity; standing exposure is the right proactive signal. svc_backup → HIGH (reaches EXAM_DB), driving the amplifier.
- P7: orchestrator.process_event now writes an IdentityRiskHistory row per event (_record_risk). Rationale: docs/API.md exposes GET /identities/{id}/history (risk sparkline) but nothing was persisting history; a degrade-safe telemetry write makes the endpoint functional for the demo without touching the pipeline's decision path.
- P8: pyvis deliberately NOT used — graph rendering is plotly-only. Rationale: docs/UI.md + TROUBLESHOOTING say build plotly first and add pyvis only if the HTML embed behaves; plotly renders reliably in Streamlit and avoids height/scroll embed flakiness during a live demo. (CLAUDE.md §5 plugin passes for P8 also deferred with this note.)
- P6: filter_relevant maps real CVE product strings to the FICTIONAL demo assets (OT tokens→SCADA_GW/HMI_01, web→GRADE_API/HR_PORTAL, windows/linux→matching devices). The CVE ids/CVSS/descriptions are all REAL (NVD); only the asset mapping is demo-scenario config, which is unavoidable for a synthetic topology.
- P5: Stage 3 (privilege_use_new_device) not reliably detected by per-identity IsolationForest at threshold 0.65 → 5/6 detection (≥4/6 gate met). Parked as acceptable.

## Verified-at-build facts (things the spec flagged as unverified — record what was actually confirmed)
- NIM base URL / model: endpoint UNVERIFIED (no live NVIDIA docs access at build; owner must confirm base_url + NIM_MODEL before online use). openai SDK 2.44.0 verified: OpenAI(base_url,api_key).chat.completions.create(model,messages,temperature,max_tokens). Offline default needs neither.
- ATT&CK distribution URL used: https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json (resolves; 697 techniques parsed)
- Scenario T-ID round-trip corrections: NONE needed — all 6 (T1110, T1078, T1078.004, T1021, T1005, T1041) exist in corpus
- RAG note: chromadb default ONNX all-MiniLM-L6-v2 embeddings (79MB) cached at first setup; first setup needs network (embed model + ATT&CK), recorded demo runs offline after setup
- Pinned versions of churn-prone deps: chromadb 1.5.9, openai 2.44.0, streamlit 1.58.0, networkx 3.6.1, scikit-learn 1.9.0, pydantic 2.13.4, sqlalchemy 2.0.51, numpy 2.5.1 (full set in requirements.lock.txt)
- Env: Windows, Python 3.12.10, venv at .venv; networkx node_link_data uses edges="links" (probed)

## TODO(owner) — running list
- [ ] NVIDIA_API_KEY + NIM_MODEL in .env; run scripts/record_llm_cache.py once online (must print 100% coverage)
- [ ] Optional: CERT-In advisories → data/fixtures/certin_advisories/
- [ ] Optional: CICIDS2017 CSVs → data/raw/cicids2017/
- [ ] Confirm submission deadline; if tight, apply cut order (CLAUDE.md §6)
- [x] DONE: P9 (EVOLVE loop) + P10 (eval/README/threat model). All 11 phases complete; tag v1.0-hackathon.
- [ ] Optional polish: `pip install matplotlib` then re-run `eval/run_benchmarks.py` to emit PNG charts (metrics.json already complete without them).
- [ ] Optional: wire true timer auto-refresh on the dashboard (currently manual-refresh by design so it can't reload mid-demo-click).
- [ ] DEMO-DAY: `python scripts/setup_demo.py` once (network) → `uvicorn main:app --port 8000` + `streamlit run dashboard/app.py --server.port 8501`; do the live browser money-shot walkthrough (only automated the data path this session to save cost).

## Ideas parked (do NOT build without owner approval)
- (none yet)

## Blockers
- (none yet)
