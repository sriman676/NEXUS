# PHASE 1 — Data layer
Open docs/DATA.md + docs/DB_SCHEMA.md. Build:
1. `db/models.py` — ALL tables from DB_SCHEMA.md (SQLAlchemy), `init_db()` idempotent, WAL pragma.
2. `data/synthetic.py` — seeded generator: 7 clean days, event schema per DATA.md §1.
3. `data/attack_scenarios.py` — Operation SILENT VAULT (6 fixed-timestamp stages) AND variant `silent_vault_b` (same TTPs, shifted timing + second victim identity, deterministic), plus `ground_truth(name)`.
4. `tests/test_data.py` per docs/TESTING.md §3-P1.
SELF-REVIEW LOOP, then GATES: pytest green · determinism test passes twice in a row · commit `P1: data layer`.
STOP.
