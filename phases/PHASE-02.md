# PHASE 2 — HIDRA core
Open docs/HIDRA_ENGINE.md (entire file is the contract). Build `core/identity_graph.py`, `core/features.py`, `core/baseline.py` (per-identity primary + cohort fallback), `core/risk_scorer.py` (CARW, weight profiles NORMAL/ELEVATED/CAMPAIGN_ACTIVE), `core/__init__.py::HIDRAEngine`, and the seeded demo topology builder used by setup.
Anti-hallucination: probe installed networkx/sklearn APIs before use (CLAUDE.md §2.1). Persist IsolationForest + score-normalization bounds together (docs/TROUBLESHOOTING.md sklearn note).
`tests/test_hidra.py` per TESTING.md §3-P2.
SELF-REVIEW LOOP, then GATES: pytest green · commit `P2: hidra core`.
STOP.
