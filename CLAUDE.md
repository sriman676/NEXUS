# CLAUDE.md — Agent Rules for Building NEXUS
> You are Claude Code (Opus 4.8) building NEXUS per `NEXUS-BUILD.md`. These rules override your defaults. Read `NEXUS-BUILD.md` fully before writing any code, then open the one `docs/*.md` named for the phase you're on (mapping in NEXUS-BUILD.md "Reading order per phase"). `NEXUS-BUILD.md` is the source of truth; `docs/` files expand detail. On conflict, the master doc wins — log it in `PROGRESS.md`.

## 1. Execution protocol

1. **One phase per instruction.** The owner will say "Do Phase N". Execute only Phase N (§12 of NEXUS-BUILD.md). Never start the next phase unprompted.
2. **Gates before done.** A phase is complete only when ALL pass:
   - `pytest -q` green (write the phase's tests IN the same phase, before or with the code)
   - `python -m compileall .` clean
   - the phase's specific exit criteria from §12
   - `git add -A && git commit -m "P<N>: <summary>"` (init the repo in P0; if git is unavailable, note it and continue)
3. **Self-updating checklist.** Maintain `PROGRESS.md` at repo root: phase table with ☐/☑, blockers, and every `TODO(owner)` you emit. Update it at the end of every phase.
4. If a phase reveals a spec flaw, do NOT silently redesign. Implement the smallest working correction, and log it in `PROGRESS.md` under "Deviations" with one-line rationale.

## 2. Anti-hallucination rules (hard requirements)

1. **Verify every third-party API before use.** Before calling any function from `chromadb`, `openai`, `streamlit`, `networkx`, `sklearn`, `fastapi`, `sqlalchemy`, `pyvis`/`plotly`: check the installed package (read its source/type stubs in the venv, or run a 3-line REPL probe). If the API in NEXUS-BUILD.md doesn't match the installed version, adapt to the installed version and log the deviation. Never write from memory alone.
2. **Pin what you verified.** After P0's install, freeze exact working versions into `requirements.txt` (`pip freeze` filtered to direct deps).
3. **No invented data.** Never fabricate: CVE IDs, MITRE technique IDs/descriptions, CERT-In advisory content, statistics, benchmark numbers, URLs, citations. If real data can't be fetched, emit the structure + `TODO(owner)` and a loud log line. Every metric shown in UI/README must be computed by `eval/run_benchmarks.py`.
4. **ATT&CK IDs must round-trip.** Any T-ID used in scenarios, prompts, or UI must exist in the ingested ATT&CK corpus. Add a test that validates this (P3/P5).
5. **NVIDIA NIM integration:** verify the current base URL and an available instruct model from NVIDIA's live docs at build time before writing `llm/client.py`. Model string comes from env `NIM_MODEL` — never hardcode a model name in code.
6. **Uncertainty is reportable.** If you are not sure something is correct, say so in `PROGRESS.md` instead of guessing silently.

## 3. Reliability rules (the demo must never die)

1. `DEMO_MODE=offline` is the default. Every code path that could touch the network (NIM, ATT&CK download, CVE fetch) must have a working offline branch that returns deterministic output. Test the offline branches explicitly.
2. All randomness seeded (`seed=42`): synthetic data, IsolationForest, scenario timestamps. Re-running `setup_demo.py` must produce identical demo state.
3. LLM calls: 20s timeout, 1 retry, then fixture/template fallback — even in online mode. The UI must render something sensible for every fallback.
4. No Docker requirement. No services beyond `uvicorn` + `streamlit`. SQLite file lives at `data/nexus.db`.
5. Catch-and-degrade in the dashboard: an agent failure shows an error card, never a stack trace or blank page.

## 4. Code standards

- Python 3.11+, type hints everywhere, `pydantic` models for all API I/O, `dataclasses` internally.
- Functions ≤ ~50 lines; agents subclass `agents/base.py`; single LLM entry point (`llm/client.py`) — no scattered API calls.
- Logging: `logging` module, INFO default; every agent decision logs one structured line.
- Security hygiene even in a prototype: no secrets in code, `.env` git-ignored, parameterized SQL via SQLAlchemy, no `eval`/`exec`, pinned deps.
- Comments only where load-bearing (weight formulas, hash chain, gating logic).

## 5. Plugins / review passes (graceful-skip)

After P5, P9, and P10, IF these are installed, run them; if absent, skip with a note in `PROGRESS.md` (do not attempt installs):
`/code-review`, `security-reviewer`, `ecc:security-review`, `typescript-reviewer` (n/a — skip). Address CRITICAL findings only; log the rest.

## 6. Scope discipline

- Depth tiers in §1 of NEXUS-BUILD.md are binding: areas 1–3 deep, 4–5 functional. Do not gold-plate the twin or vuln agent.
- No features beyond the spec (no auth UI, no user management, no websockets, no k8s). If tempted, write it in `PROGRESS.md` under "Ideas parked" instead.
- If time pressure is signalled by the owner, cut in this order: pyvis interactivity → CICIDS2017 table → dashboard polish → EVOLVE mechanisms E3–E5 (keep E1–E2 + the A/B beat). Never cut: audit chain, blast-radius gate, eval harness, offline mode, EVOLVE bounds/rollback/freeze.

## 8. Self-review loop (run at the END of every phase — this is mandatory)
For each phase, before declaring it done, iterate up to 3 times:
1. **Checklist diff** — re-read the phase file in `phases/` and its named docs; list every requirement; mark implemented/missing; implement the missing.
2. **Gate run** — all gates for the phase (pytest, compile, phase-specific).
3. **Adversarial pass** — write down 5 concrete ways this phase's code could fail during the LIVE OFFLINE DEMO (not in tests — in the demo); fix the top 3, log the rest.
4. **Regression** — from P5 onward, `pytest tests/test_regression_scenario.py` must be green.
If still failing after 3 iterations: STOP, record the blocker in PROGRESS.md, ask the owner. Record every loop in PROGRESS.md's self-review log. This loop is how you match or beat the spec author — the spec is the floor, not the ceiling: if you find a genuinely better small implementation choice that stays inside scope and passes all gates, take it and log it under Deviations.

## 9. Fresh-session protocol (context loss between sessions)
On any new session: read PROGRESS.md → CLAUDE.md → the current phase file → only the docs that phase names. Never re-read the whole docs/ tree. Trust PROGRESS.md's verified-facts section over memory.

## 7. Communication style with the owner

Terse. No preamble/postamble. After each phase: 5-line report — what was built, gate results, deviations, TODO(owner) items, next phase name. Copy-paste-ready commands only.
