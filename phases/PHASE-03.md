# PHASE 3 — RAG
Open docs/RAG.md. Build `rag/ingest.py`, `rag/retrieve.py`, `rag/setup_rag.py`.
VERIFY at runtime, do not assume: (a) installed chromadb client API shape; (b) the current canonical MITRE ATT&CK STIX distribution URL — if download fails or is ambiguous, build and use the committed `attck_subset.json` fallback (create it now from the downloaded bundle: the ~40 techniques most relevant to the scenario TTP families) and log the situation in PROGRESS.md.
Round-trip gate: every T-ID referenced in `data/attack_scenarios.py` must exist in the ingested corpus — if any doesn't, CORRECT the scenario mapping to the true T-ID from the corpus and log the correction (never keep an unverified ID).
`tests/test_rag.py` per TESTING.md §3-P3.
SELF-REVIEW LOOP, GATES: pytest green · commit `P3: rag`.
STOP.
