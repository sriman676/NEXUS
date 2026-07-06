# DB_SCHEMA — SQLite Schema (complete)
> One file: `data/nexus.db`. SQLAlchemy models in `db/models.py`; DDL below is the contract. WAL mode ON (`PRAGMA journal_mode=WAL`) so API + dashboard can read concurrently.

```sql
-- ============ identity / risk ============
CREATE TABLE identity_graph_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  snapshot_time TEXT DEFAULT (datetime('now')),
  graph_json TEXT NOT NULL,
  node_count INTEGER, edge_count INTEGER
);
CREATE TABLE identity_risk_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  identity_id TEXT NOT NULL,
  risk_score REAL NOT NULL,
  risk_level TEXT NOT NULL,
  risk_dimensions TEXT NOT NULL,        -- JSON {dim: score}
  active_weights TEXT NOT NULL,         -- JSON {dim: weight}
  recorded_at TEXT DEFAULT (datetime('now'))
);
CREATE INDEX ix_rh_identity_ts ON identity_risk_history(identity_id, recorded_at);

-- ============ events / alerts ============
CREATE TABLE raw_events (
  event_id TEXT PRIMARY KEY,            -- sha256(canonical_json)  → idempotency
  identity_id TEXT, device_id TEXT,
  ts TEXT NOT NULL, event_type TEXT,
  payload TEXT NOT NULL                 -- full JSON
);
CREATE TABLE anomaly_events (
  event_id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  anomaly_score REAL NOT NULL,
  risk_level TEXT NOT NULL,
  top_features TEXT NOT NULL,           -- JSON [[feature, contribution], ...]
  ts TEXT NOT NULL,
  source_event_id TEXT REFERENCES raw_events(event_id)
);
CREATE INDEX ix_anom_ts ON anomaly_events(ts);

-- ============ attribution ============
CREATE TABLE attributions (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  ttp_cluster TEXT NOT NULL,            -- JSON [{id,name,confidence}]
  campaign_id TEXT,
  kill_chain_stage TEXT,
  predicted_next_ttps TEXT,             -- JSON [str]
  attribution_confidence REAL,
  citations TEXT,                       -- JSON [chunk_id]
  llm_used INTEGER NOT NULL DEFAULT 0,  -- 0=fixture/template, 1=live — honesty in the demo
  ts TEXT NOT NULL
);

-- ============ response / audit ============
CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  execution_id TEXT NOT NULL,
  step_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  row_hash TEXT NOT NULL,               -- sha256(prev_hash || step_json)
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE escalation_queue (
  escalation_id TEXT PRIMARY KEY,
  identity_id TEXT, risk_score REAL,
  ttp_cluster TEXT, blast_radius INTEGER,
  recommended_playbook TEXT,
  status TEXT DEFAULT 'OPEN',           -- OPEN|APPROVED|REJECTED
  operator_id TEXT, resolved_at TEXT,
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE playbook_executions (
  execution_id TEXT PRIMARY KEY,
  playbook TEXT NOT NULL, identity_id TEXT NOT NULL,
  authorisation TEXT NOT NULL,          -- autonomous|escalated
  outcome TEXT NOT NULL,                -- success|failed|pending
  reversal_state TEXT,                  -- JSON: prior state for rollback
  started_at TEXT, finished_at TEXT
);

-- ============ vulns ============
CREATE TABLE vuln_queue (
  cve_id TEXT PRIMARY KEY,              -- REAL CVE ids only (fixture/NVD)
  cvss REAL, affected_products TEXT,    -- JSON
  identity_risk_weight REAL,
  priority_rank INTEGER,
  remediation_guidance TEXT,
  computed_at TEXT
);

-- ============ twin ============
CREATE TABLE simulations (
  simulation_id TEXT PRIMARY KEY,
  request_json TEXT NOT NULL,
  result_json TEXT,                     -- SimulationResult when done
  status TEXT DEFAULT 'running',        -- running|done|failed
  created_at TEXT DEFAULT (datetime('now'))
);

-- ============ EVOLVE (Layer 6) ============
CREATE TABLE alert_feedback (
  event_id TEXT PRIMARY KEY REFERENCES anomaly_events(event_id),
  verdict TEXT NOT NULL,                -- TP|FP
  operator_id TEXT NOT NULL,
  ts TEXT DEFAULT (datetime('now'))
);
CREATE TABLE attribution_feedback (
  attribution_id TEXT PRIMARY KEY REFERENCES attributions(id),
  verdict TEXT NOT NULL,                -- CONFIRM|REJECT
  operator_id TEXT NOT NULL,
  ts TEXT DEFAULT (datetime('now'))
);
CREATE TABLE config_versions (
  version INTEGER PRIMARY KEY AUTOINCREMENT,
  config_json TEXT NOT NULL,            -- thresholds per cohort + CARW weights + efficacy table
  created_by TEXT NOT NULL,             -- 'evolve_cycle'|'rollback'|'seed'
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE evolution_log (
  event_id TEXT PRIMARY KEY,
  mechanism TEXT NOT NULL,              -- E1..E5
  parameter TEXT NOT NULL,
  before_json TEXT NOT NULL, after_json TEXT NOT NULL,
  evidence_ids TEXT NOT NULL,           -- JSON [str]
  config_version INTEGER REFERENCES config_versions(version),
  ts TEXT DEFAULT (datetime('now'))
);

-- ============ misc ============
CREATE TABLE dashboard_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL, ref_id TEXT,
  ts TEXT DEFAULT (datetime('now'))
);
CREATE TABLE scenario_runs (
  run_id TEXT PRIMARY KEY,
  scenario TEXT NOT NULL,
  report_json TEXT NOT NULL,            -- ScenarioRunReport
  created_at TEXT DEFAULT (datetime('now'))
);
```

## Rules
- SQLite has no true append-only enforcement — the hash chain IS the tamper evidence; `verify_chain()` recomputes from row 1.
- All JSON columns validated through Pydantic before write.
- `init_db()` is idempotent (CREATE IF NOT EXISTS); `scripts/setup_demo.py --reset` drops and recreates, then seeds config_versions v1 with base weights/thresholds.
- Datetimes stored as UTC ISO8601 strings; parse at the edge only.
