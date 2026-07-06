# PHASE 9 — EVOLVE (self-evolving loop)
Open docs/EVOLVE.md — the entire file is the contract, including the four invariants (§0), the five mechanisms (§2), API (§4), UI page 7 completion (§5), and the A/B demo beat (§6).
Build `evolve/engine.py`, `evolve/loop.py`, `evolve/models.py`; wire feedback tables; replace P7 stubs with real endpoints; finish dashboard page 7 charts + buttons; add `nexus_incidents` collection write-back + attribution retrieval from it; implement scenario reset-keeping-config for the A/B beat.
`tests/test_evolve.py` per TESTING.md §3-P9 — the 1000-cycle bounds fuzz and the poisoning-guard test are non-negotiable.
SELF-REVIEW LOOP, GATES: pytest green · full A→feedback→cycle→B flow works offline · regression green · commit `P9: evolve`.
STOP.
