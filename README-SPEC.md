# NEXUS — Build Spec Pack (index)
> Give this whole folder to Claude Code. It is the complete blueprint; no code is included yet — Claude Code writes it phase by phase.

## What's here
- **`NEXUS-BUILD.md`** — master spec (PRD + architecture + all technical requirements + 10-phase build plan). Source of truth.
- **`CLAUDE.md`** — agent rules (one phase per instruction, gates, anti-hallucination, offline-first, scope discipline). Claude Code obeys this always.
- **`phases/PHASE-00.md … PHASE-10.md`** — paste-ready per-phase instructions for Claude Code (one file per session/phase).
- **`PROGRESS-TEMPLATE.md`** — self-updating build-state file (Claude Code copies to PROGRESS.md in P0; fresh sessions resume from it).
- **`docs/`** — subsystem deep-dives:
  - `HIDRA_ENGINE.md` — identity graph, 14-feature vector, CARW risk scorer
  - `AGENTS.md` — the 5 agents on a plain async orchestrator
  - `ORCHESTRATOR.md` — pipeline control flow, degrade paths, invariants
  - `PLAYBOOKS.md` — 5 containment playbooks + hash-chained audit
  - `EVOLVE.md` — **Layer 6: the self-evolving loop** (bounded, versioned, audited, freezable; A/B demo beat)
  - `DATA.md` — synthetic logs + Operation SILENT VAULT (A + B variants) + CICIDS2017 (optional)
  - `RAG.md` — ChromaDB over MITRE ATT&CK + CERT-In (+ nexus_incidents memory)
  - `LLM_LAYER.md` — NIM client, offline cache, JSON repair, prompt registry
  - `DB_SCHEMA.md` — complete SQLite schema
  - `CONFIG.md` — settings contract + .env.example
  - `API.md` — FastAPI endpoint surface (+ EVOLVE routes)
  - `UI.md` — 7-page Streamlit SOC dashboard
  - `TESTING.md` — per-phase test plan + regression scenario (golden hash)
  - `EVAL.md` — benchmark harness; every shown number originates here
  - `DEMO_SCRIPT.md` — offline demo runbook + 3:30 video shot list
  - `SECURITY.md` — hygiene, honest limitations, threat-model-your-own-tool
  - `SCALABILITY.md` — production-swap narrative for the 15% criterion
  - `TROUBLESHOOTING.md` — known failure modes (chromadb/streamlit/sqlite/NIM)
  - `REQUIREMENTS.md` — dependencies (verify + freeze at build)
  - `PPT_DESIGN.md` — 12-slide deck design brief

## How to start (in Claude Code, repo root = this folder)
```
Read CLAUDE.md and NEXUS-BUILD.md fully, then execute phases/PHASE-00.md.
```
Then paste `phases/PHASE-01.md` … `phases/PHASE-10.md` one per instruction. Each phase ends with a mandatory self-review loop (CLAUDE.md §8) and, from P5 on, a demo-regression test — this is the build-side self-improvement loop.

## Owner TODOs before recording (NEXUS-BUILD.md §15)
NVIDIA NIM key + `NIM_MODEL` in `.env`; run `scripts/record_llm_cache.py` once online; optional CERT-In advisories + CICIDS2017; verify submission deadline and time-box P6/P8 polish.

## Not certain / verify at build (flagged honestly, per your preferences)
- NVIDIA NIM base URL and current instruct model — I could not verify these; CLAUDE.md forces a live-docs check before `llm/client.py`.
- The exact canonical MITRE ATT&CK distribution repo/path — verify at ingest; committed subset is the fallback.
- The five SILENT VAULT ATT&CK T-IDs (T1110/T1078/T1021/T1005/T1041) are my mapping from technique descriptions; a round-trip test against the ingested corpus must confirm each before use.
- All benchmark numbers must come from `eval/run_benchmarks.py` — none are pre-filled anywhere.
