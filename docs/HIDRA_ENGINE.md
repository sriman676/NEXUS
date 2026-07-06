# HIDRA Core Engine — Implementation Specification (v2, merged)
> Hybrid Identity Detection and Risk Architecture — the correlation engine every NEXUS agent queries before acting.
> Master doc: `../NEXUS-BUILD.md`. Rules: `../CLAUDE.md`.

## 1. Capabilities
1. **Identity Graph** — persistent graph of users, devices, service accounts, API keys, assets.
2. **Hybrid Detector** — behavioural + biometric-proxy signals → per-identity anomaly score.
3. **Context-Adaptive Risk Weighting (CARW) Scorer** — composite identity risk from 5 weighted dimensions with campaign-driven weight shifts. (CARW is the classical implementation of the adaptive-weighting concept in the owner's HIDRA paper; do not use physics terminology in code, UI, or docs.)

No agent acts without a current identity risk score.

## 2. Identity Graph — `core/identity_graph.py`

Node types + required attributes:
```python
NODE_TYPES = {
    "user":            ["user_id", "role", "department", "clearance_level"],
    "device":          ["device_id", "os", "ip", "mac", "last_seen"],
    "service_account": ["sa_id", "service_name", "privilege_level"],
    "api_key":         ["key_hash", "owner_id", "scope", "created_at"],
    "asset":           ["asset_id", "name", "criticality"],   # criticality 1–5; 3 crown jewels: EXAM_DB, SCADA_GW, AD_DC01
}
EDGE_TYPES = {
    "LOGGED_IN_FROM":   ("user", "device"),
    "OWNS":             ("user", "device"),
    "USES":             ("user", "api_key"),
    "RUNS_AS":          ("service_account", "device"),
    "AUTHENTICATED_BY": ("user", "service_account"),
    "ACCESSED":         ("user", "asset"),      # lateral-movement / data-touch evidence
    "CAN_REACH":        ("device", "asset"),    # network adjacency for twin path enumeration
}
```

Core class (NetworkX `DiGraph` inside):
```python
class IdentityGraph:
    def add_identity(self, node_type: str, node_id: str, attributes: dict) -> None
    def add_relationship(self, src_id: str, dst_id: str, edge_type: str, metadata: dict) -> None
    def get_identity_neighbours(self, node_id: str, depth: int = 2) -> list[str]
    def compute_blast_radius(self, node_id: str) -> int          # nodes reachable within depth=2
    def get_access_scope(self, identity_id: str) -> dict         # {"systems": [...], "privilege_level": int, "lateral_reach": int}
    def save_snapshot(self, session) -> None                     # JSON blob → SQLite identity_graph_snapshots
    def load_snapshot(self, session, timestamp: str = "latest") -> None   # used by Digital Twin (works on a COPY)
```

SQLite persistence (SQLAlchemy models in `db/models.py`):
```sql
CREATE TABLE identity_graph_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_time TEXT DEFAULT (datetime('now')),
    graph_json TEXT NOT NULL,
    node_count INTEGER, edge_count INTEGER
);
CREATE TABLE identity_risk_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_id TEXT, risk_score REAL,
    risk_dimensions TEXT,            -- JSON
    recorded_at TEXT DEFAULT (datetime('now'))
);
```

Demo topology (seeded in `scripts/setup_demo.py`): ~60 users, 40 devices, 12 service accounts, 8 API keys, 20 assets.

## 3. Hybrid Detector — `core/features.py` + `core/baseline.py`

### 3.1 Signal categories
Behavioural: login-time pattern, session duration, access volume, privilege-escalation frequency, lateral movement (new device/IP), exfil proxy (bytes ratio), failed-auth rate.
Biometric-proxy (log-derivable, no hardware): inter-event timing variance, endpoint-sequence entropy, active-hours rhythm, command n-gram/entropy fingerprint.

### 3.2 Canonical 14-feature vector (order is a contract — test it)
```python
FEATURE_COLUMNS = [
    "hour_of_day",            # 0–23
    "day_of_week",            # 0–6
    "session_duration_mins",
    "request_count",
    "failed_auth_count",
    "new_device_flag",        # 0/1
    "privilege_esc_count",
    "bytes_sent_mb",
    "bytes_recv_mb",
    "exfil_ratio",            # bytes_sent / max(bytes_recv, ε)
    "unique_endpoints",
    "command_entropy",        # Shannon entropy over command tokens
    "inter_event_timing_std",
    "lateral_hop_count",      # new assets/IPs touched in session
]  # N_FEATURES = 14
```

### 3.3 Baselines — per-identity primary, cohort fallback (merged design)
```python
class HybridDetector:
    def __init__(self, window_days: int = 30):
        # per-identity IsolationForest where ≥ MIN_EVENTS history exists;
        # cohort (department × role) IsolationForest as fallback for cold-start identities.
        self.isolation_forest_params = dict(n_estimators=100, contamination=0.05, random_state=42)
    def build_baseline(self, identity_id: str, historical_events: list[dict]) -> IdentityBaseline
    def score_event(self, identity_id: str, event: dict) -> float
        # decision_function() normalised to [0,1]; 1.0 = most anomalous
    def extract_features(self, event: dict) -> np.ndarray   # shape (1, 14), FEATURE_COLUMNS order
```
Baselines trained on the 7 clean synthetic days (see `DATA.md`) at setup time; persisted with joblib to `models/`. The per-identity/cohort split is a README scalability talking point: O(identities) precision where data allows, O(cohorts) cost floor.

## 4. CARW Risk Scorer — `core/risk_scorer.py`

### 4.1 Five dimensions (base weights sum to 1.0 — the vuln term closes the loop with Agent 4)
```python
RISK_DIMENSIONS = {
    "behavioural_anomaly":    0.30,   # HybridDetector score
    "privilege_level":        0.20,   # IdentityGraph access scope
    "lateral_reach":          0.20,   # normalised blast radius
    "threat_environment":     0.15,   # active campaign context from Attribution Agent
    "vulnerability_exposure": 0.15,   # from Vuln Agent: CVE exposure of reachable assets
}
```

### 4.2 Weight profiles (config-driven; the switch is unit-tested)
`NORMAL` = base weights. `ELEVATED` / `CAMPAIGN_ACTIVE` shift weight toward dimensions matching the confirmed campaign's TTP surface (e.g. a privilege-escalation campaign raises `privilege_level` + `lateral_reach`). Called by the Attribution Agent via `update_threat_environment(active_campaign_ttps)`.

```python
class CARWRiskScorer:
    def compute_risk_score(self, identity_id, anomaly_score, identity_graph,
                           threat_context, vuln_exposure) -> RiskScore
    def update_threat_environment(self, active_campaign_ttps: list[str]) -> None
```

### 4.3 Thresholds (0.0–1.0 scale, four tiers — used everywhere: UI, gating, API)
```python
RISK_THRESHOLDS = {"LOW": (0.0, 0.40), "MEDIUM": (0.40, 0.65), "HIGH": (0.65, 0.80), "CRITICAL": (0.80, 1.0)}
```

### 4.4 RiskScore model (Pydantic — the system-wide contract)
```python
class RiskScore(BaseModel):
    identity_id: str
    composite_score: float            # [0,1]
    risk_level: str                   # LOW | MEDIUM | HIGH | CRITICAL
    dimension_breakdown: dict         # {dimension: score}
    active_weights: dict              # {dimension: weight used}  ← shown in UI drill-down
    confidence: float
    computed_at: datetime
    blast_radius: int
    recommended_action: str           # monitor | alert | contain | isolate
```

## 5. Integration contract — `core/__init__.py`
```python
class HIDRAEngine:
    def process_event(self, event: dict) -> RiskScore
        # 1 attribute event→identity  2 extract features  3 anomaly score
        # 4 CARW composite            5 update graph      6 return RiskScore
    def get_identity_risk(self, identity_id: str) -> RiskScore
    def get_high_risk_identities(self, threshold: float = 0.65) -> list[RiskScore]
```
Single entry point; all five agents and the API call only these three methods.

## 6. Initialisation (FastAPI lifespan)
1. Load graph snapshot from SQLite (or seed on first run). 2. Build baselines from the clean synthetic window. 3. Load threat context (empty → `NORMAL` profile).
