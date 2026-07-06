# PLAYBOOKS — Response Playbook Definitions (v2, merged)
> Identity-scoped containment executed by the Response Agent. All actions SIMULATED (state change + log), never real network calls.

## Design principles (unchanged from v1 — these are judging gold)
1. **Identity-scoped** — every playbook targets an `identity_id`, not just an IP/device.
2. **Simulated** — `[SIMULATED]` steps mutate DB/graph state and log; no real firewall/EDR calls. Never claim otherwise.
3. **Immutable, tamper-evident log** — every step appended to the hash-chained audit table (§ below).
4. **Reversible** — each action records prior state for demo rollback.

## Base class — `playbooks/base.py`
```python
class PlaybookBase(ABC):
    name: str
    description: str
    blast_radius: int                    # 1–5, static per playbook (gating input)
    estimated_duration_seconds: int
    requires_human_approval: bool = False

    def __init__(self, session, hidra_engine): ...
    @abstractmethod
    def execute(self, identity_id: str, context: dict) -> dict
    def _log_step(self, step_name, action, result, details):
        # appends to audit chain IMMEDIATELY (no batching)
```

## The five playbooks (definitions as data in `playbooks/definitions.py`, classes per file)

| # | Name | blast_radius | Trigger (from Response Agent table) | Steps (all [SIMULATED]) |
|---|---|---|---|---|
| PB-1 | `revoke_credential` | 1 | HIGH + new_device OR HIGH other | revoke identity's api_key nodes → invalidate active sessions → set force-password-reset flag → log keys/sessions |
| PB-2 | `isolate_endpoint` | 2 | CRITICAL + blast ≤ limit | list identity's devices → per-device firewall deny rule (state flag) → mark identity ISOLATED → force risk to 1.0 while isolated |
| PB-3 | `block_ip` | 2 | HIGH + exfil_ratio > 2.0 | validate IPs not internal SOC ranges (safety check) → perimeter deny per IP → log rule ids + evidence event ids |
| PB-4 | `snapshot_state` | 1 | alongside any HIGH/CRITICAL | serialize identity node+edges, last 100 events, RiskScore breakdown, trigger event → forensic package (JSON blob, forensic_id) — timestamped, hash-chained ⇒ evidence-grade |
| PB-5 | `escalate_human` | n/a | blast > limit OR CRITICAL-clearance identity | create escalation record → dashboard pending card → NO containment until human decision |

`disable_service_account` from the interim spec is folded into PB-1 (service accounts are identities; revocation path is identical).

## Auto-execution gate (restate — single source of truth is AGENTS.md §3)
`auto iff risk_score > 0.75 AND playbook.blast_radius ≤ 2 AND identity blast_radius ≤ BLAST_RADIUS_LIMIT(5)`; else PB-5.

## Audit chain — SQLite (replaces the v1 Postgres append-only rules, which SQLite lacks)
```sql
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    execution_id TEXT NOT NULL,
    step_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL,          -- sha256(prev_hash + step_json)
    created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE escalation_queue (
    escalation_id TEXT PRIMARY KEY,
    identity_id TEXT, risk_score REAL,
    ttp_cluster TEXT,                -- JSON
    blast_radius INTEGER,
    recommended_playbook TEXT,
    status TEXT DEFAULT 'OPEN',      -- OPEN | APPROVED | REJECTED
    operator_id TEXT, resolved_at TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);
```
`verify_chain()` recomputes hashes head-to-tail; API `GET /api/audit` returns `{verified: bool, length: int}`; dashboard shows the VERIFIED badge. Unit test: tamper one row → verification fails.

Audit entry JSON (v1 schema kept):
```json
{"action_id":"uuid","timestamp":"ISO8601","agent":"response_agent","playbook":"isolate_endpoint",
 "identity_id":"...","identity_risk_score":0.92,"ttp_attributed":["T1078"],"blast_radius":2,
 "authorisation":"autonomous|escalated","outcome":"success|failed|pending","operator_id":null}
```

## Registry — `playbooks/__init__.py`
Dict `PLAYBOOK_REGISTRY[name] -> class` + `get_playbook(name, session, engine)`; unknown name raises.
