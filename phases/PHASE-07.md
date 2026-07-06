# PHASE 7 — API
Open docs/API.md (full surface) + docs/EVOLVE.md §4 (build those routes as stubs returning 501 for now, wired in P9).
Build all routers, Pydantic response models, error model, `scripts/smoke_api.sh`.
`tests/test_api.py` per TESTING.md §3-P7 (httpx AsyncClient, seeded state).
SELF-REVIEW LOOP, GATES: pytest green · smoke script all-200 (evolve stubs may 501) · regression scenario green · commit `P7: api`.
STOP.
