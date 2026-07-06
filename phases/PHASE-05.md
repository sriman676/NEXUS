# PHASE 5 — Agents 1–3, orchestrator, playbooks, audit chain  ← the heart
Open docs/AGENTS.md §0–3, docs/PLAYBOOKS.md, docs/ORCHESTRATOR.md (all three fully).
Build: `agents/base.py`, `anomaly_agent.py`, `attribution_agent.py` (with T-ID post-validation against corpus), `response_agent.py` (rule table + gate), all five playbooks + registry + hash-chain audit writer, `core/orchestrator.py` (control flow, degrade paths, timeouts, idempotency, replay_scenario, scheduler stub), `scripts/setup_demo.py` (full seed pipeline, --reset).
Tests: `test_agents.py`, `test_playbooks.py`, `test_audit_chain.py`, `test_regression_scenario.py` (with golden hash) per TESTING.md.
SELF-REVIEW LOOP with the adversarial pass emphasized: list 5 ways THIS phase breaks the live demo; fix the top 3.
GATES: pytest green · replay detects ≥4/6 stages offline · gate table exact · chain verifies + tamper test fails correctly · determinism golden hash stable · commit `P5: pipeline`.
STOP.
