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
| P5 | Agents 1–3 + orchestrator + playbooks + audit chain | ☐ | | |
| P6 | Vuln + Twin | ☐ | | |
| P7 | API (evolve stubbed) | ☐ | | |
| P8 | Dashboard (7 pages) | ☐ | | |
| P9 | EVOLVE loop | ☐ | | |
| P10 | Eval + README + threat model + release | ☐ | | |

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

## Deviations from spec (with one-line rationale)
- (none yet)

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

## Ideas parked (do NOT build without owner approval)
- (none yet)

## Blockers
- (none yet)
