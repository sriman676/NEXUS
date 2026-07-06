# PHASE 6 — Vuln + Twin agents
Open docs/AGENTS.md §4–5. Build `agents/vuln_agent.py` (offline-first cve_snapshot; identity-weighted priority; NEVER fabricate CVE IDs — if the fixture can't be populated with real NVD data now, emit structure + TODO(owner) and use clearly-labelled SAMPLE-DATA-NOT-REAL placeholders that the UI renders with a warning ribbon) and `agents/twin_agent.py` (graph copy, TTP-guided traversal, what-if control change, impact tiers).
`tests/test_vuln_twin.py` per TESTING.md §3-P6. Keep depth demo-grade (NEXUS-BUILD.md §1 tiers) — no gold-plating.
SELF-REVIEW LOOP, GATES: pytest green incl. regression scenario still green · commit `P6: vuln+twin`.
STOP.
