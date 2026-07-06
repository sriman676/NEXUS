# PROGRESS.md — Build State (maintained by Claude Code, updated every phase)
> Copy of PROGRESS-TEMPLATE.md. Fresh sessions: read this FIRST, then CLAUDE.md, then the current phase file.

## Phase checklist
| Phase | Deliverable | Status | Commit | Gate results |
|---|---|---|---|---|
| P0 | Scaffold | ☐ | | |
| P1 | Data layer + SILENT VAULT A/B | ☐ | | |
| P2 | HIDRA core (graph, features, CARW) | ☐ | | |
| P3 | RAG (ATT&CK + advisories) | ☐ | | |
| P4 | LLM layer (NIM + offline cache) | ☐ | | |
| P5 | Agents 1–3 + orchestrator + playbooks + audit chain | ☐ | | |
| P6 | Vuln + Twin | ☐ | | |
| P7 | API (evolve stubbed) | ☐ | | |
| P8 | Dashboard (7 pages) | ☐ | | |
| P9 | EVOLVE loop | ☐ | | |
| P10 | Eval + README + threat model + release | ☐ | | |

## Self-review log (one block per phase — CLAUDE.md §8)
### P<N>
- Checklist diff vs spec: <items missed → fixed>
- Adversarial pass (5 demo-failure modes considered): <top fixes applied>
- Regression scenario: <green/red + golden hash>
- Iterations used: <n>/3

## Deviations from spec (with one-line rationale)
- (none yet)

## Verified-at-build facts (things the spec flagged as unverified — record what was actually confirmed)
- NIM base URL / model: <unverified | confirmed: ...>
- ATT&CK distribution URL used: <...>
- Scenario T-ID round-trip corrections: <...>
- Pinned versions of churn-prone deps (chromadb, openai, streamlit): <...>

## TODO(owner) — running list
- [ ] NVIDIA_API_KEY + NIM_MODEL in .env; run scripts/record_llm_cache.py once online (must print 100% coverage)
- [ ] Optional: CERT-In advisories → data/fixtures/certin_advisories/
- [ ] Optional: CICIDS2017 CSVs → data/raw/cicids2017/
- [ ] Confirm submission deadline; if tight, apply cut order (CLAUDE.md §6)

## Ideas parked (do NOT build without owner approval)
- (none yet)

## Blockers
- (none yet)
