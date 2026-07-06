# TESTING — Strategy, Fixtures, Gates
> pytest + pytest-asyncio. Tests are written IN the same phase as the code (CLAUDE.md §1.2). Target: fast (<60s full suite), deterministic, zero network.

## 1. Layout
```
tests/
├── conftest.py            # fixtures: tmp SQLite, seeded graph, fake LLM, chroma tmp dir
├── test_data.py           # P1
├── test_hidra.py          # P2
├── test_rag.py            # P3
├── test_llm.py            # P4
├── test_agents.py         # P5
├── test_playbooks.py      # P5
├── test_audit_chain.py    # P5
├── test_vuln_twin.py      # P6
├── test_api.py            # P7 (httpx AsyncClient against app factory)
├── test_evolve.py         # P9
└── test_regression_scenario.py   # P5+, re-run EVERY later phase (the self-review loop's backbone)
```

## 2. Core fixtures (conftest.py)
```python
@pytest.fixture def session(tmp_path): ...        # fresh SQLite per test, init_db()
@pytest.fixture def seeded_graph(): ...           # deterministic demo topology
@pytest.fixture def fake_llm(): ...               # LLMClient with source="template" forced; records calls
@pytest.fixture def app(session, seeded_graph, fake_llm): ...   # FastAPI app with fakes injected
@pytest.fixture def clean_run(app): ...           # setup_demo-equivalent seed → ready-to-replay state
```

## 3. Non-negotiable test cases per phase
**P1 data:** attack day contains exactly 6 SILENT VAULT stages at the fixed timestamps; two generator runs are byte-identical; event schema validates.
**P2 HIDRA:** feature vector shape==(1,14) and column order matches FEATURE_COLUMNS; risk monotonicity (raising anomaly_score never lowers composite); weight-profile switch changes active_weights and renormalizes to 1.0; blast_radius on a known toy graph equals hand-computed value; RiskScore round-trips through Pydantic.
**P3 RAG:** ingest count >0; query "password spray" returns a brute-force technique; every scenario T-ID exists in corpus (round-trip gate); empty advisories folder ingests cleanly.
**P4 LLM:** every prompt_key has a template; offline resolution never raises; cache key stability; mocked-NIM fallback on timeout.
**P5 pipeline:** replay detects ≥4/6 stages; PB auto vs escalate matches the gate table exactly (parametrized over risk×blast grid); audit chain verifies; tampering one row breaks verification; idempotent event reprocessing; the 5 orchestrator invariants (ORCHESTRATOR.md §7).
**P6:** vuln ranking — construct two CVEs where identity term flips the CVSS order and assert the flip; twin — control change strictly reduces crown-jewel reachability on the seeded topology; twin never mutates the live graph (compare snapshots).
**P7 API:** every endpoint 200 + schema-valid on seeded state; approve flow executes playbook and closes escalation; /api/audit verified=true.
**P9 EVOLVE:** bounds fuzz — 1000 random feedback cycles keep thresholds∈[0.50,0.80] and weight drift ≤0.05/dim; MALICIOUS windows excluded from retrain set; rejected baseline refresh (regression gate) keeps old model; rollback restores exact prior config; freeze stops mutations.

## 4. The regression scenario test (self-review backbone)
`test_regression_scenario.py`: from clean seed, replay silent_vault offline; assert stage detections, gate behavior, chain verification, and determinism (report hash equals stored golden hash — update golden ONLY deliberately, with a PROGRESS.md note). Every phase after P5 must leave this green. This is what stops later phases silently breaking the demo.

## 5. Commands
```bash
pytest -q                          # full suite (phase gate)
pytest -q tests/test_regression_scenario.py   # quick demo-safety check
```
No network in any test. No sleeps >0.1s. If a test needs "time passing", inject a fake clock.
