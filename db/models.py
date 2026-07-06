"""SQLAlchemy models — full schema from docs/DB_SCHEMA.md.

JSON-bearing columns are TEXT; callers validate through Pydantic before write.
Datetimes are UTC ISO8601 strings. init_db() (db/session.py) is idempotent.
"""
from __future__ import annotations

from sqlalchemy import Integer, Float, Text, ForeignKey, Index, text
from sqlalchemy.orm import Mapped, mapped_column

from db.session import Base

_NOW = text("(datetime('now'))")


# ============ identity / risk ============
class IdentityGraphSnapshot(Base):
    __tablename__ = "identity_graph_snapshots"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_time: Mapped[str] = mapped_column(Text, server_default=_NOW)
    graph_json: Mapped[str] = mapped_column(Text, nullable=False)
    node_count: Mapped[int | None] = mapped_column(Integer)
    edge_count: Mapped[int | None] = mapped_column(Integer)


class IdentityRiskHistory(Base):
    __tablename__ = "identity_risk_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    identity_id: Mapped[str] = mapped_column(Text, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_level: Mapped[str] = mapped_column(Text, nullable=False)
    risk_dimensions: Mapped[str] = mapped_column(Text, nullable=False)   # JSON {dim: score}
    active_weights: Mapped[str] = mapped_column(Text, nullable=False)    # JSON {dim: weight}
    recorded_at: Mapped[str] = mapped_column(Text, server_default=_NOW)


Index("ix_rh_identity_ts", IdentityRiskHistory.identity_id, IdentityRiskHistory.recorded_at)


# ============ events / alerts ============
class RawEvent(Base):
    __tablename__ = "raw_events"
    event_id: Mapped[str] = mapped_column(Text, primary_key=True)   # sha256(canonical_json) → idempotency
    identity_id: Mapped[str | None] = mapped_column(Text)
    device_id: Mapped[str | None] = mapped_column(Text)
    ts: Mapped[str] = mapped_column(Text, nullable=False)
    event_type: Mapped[str | None] = mapped_column(Text)
    payload: Mapped[str] = mapped_column(Text, nullable=False)       # full JSON


class AnomalyEvent(Base):
    __tablename__ = "anomaly_events"
    event_id: Mapped[str] = mapped_column(Text, primary_key=True)
    identity_id: Mapped[str] = mapped_column(Text, nullable=False)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_level: Mapped[str] = mapped_column(Text, nullable=False)
    top_features: Mapped[str] = mapped_column(Text, nullable=False)  # JSON [[feature, contribution], ...]
    ts: Mapped[str] = mapped_column(Text, nullable=False)
    source_event_id: Mapped[str | None] = mapped_column(Text, ForeignKey("raw_events.event_id"))


Index("ix_anom_ts", AnomalyEvent.ts)


# ============ attribution ============
class Attribution(Base):
    __tablename__ = "attributions"
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    event_id: Mapped[str] = mapped_column(Text, nullable=False)
    identity_id: Mapped[str] = mapped_column(Text, nullable=False)
    ttp_cluster: Mapped[str] = mapped_column(Text, nullable=False)   # JSON [{id,name,confidence}]
    campaign_id: Mapped[str | None] = mapped_column(Text)
    kill_chain_stage: Mapped[str | None] = mapped_column(Text)
    predicted_next_ttps: Mapped[str | None] = mapped_column(Text)    # JSON [str]
    attribution_confidence: Mapped[float | None] = mapped_column(Float)
    citations: Mapped[str | None] = mapped_column(Text)              # JSON [chunk_id]
    llm_used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)  # 0=fixture/template,1=live
    ts: Mapped[str] = mapped_column(Text, nullable=False)


# ============ response / audit ============
class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    execution_id: Mapped[str] = mapped_column(Text, nullable=False)
    step_json: Mapped[str] = mapped_column(Text, nullable=False)
    prev_hash: Mapped[str] = mapped_column(Text, nullable=False)
    row_hash: Mapped[str] = mapped_column(Text, nullable=False)      # sha256(prev_hash || step_json)
    created_at: Mapped[str] = mapped_column(Text, server_default=_NOW)


class EscalationQueue(Base):
    __tablename__ = "escalation_queue"
    escalation_id: Mapped[str] = mapped_column(Text, primary_key=True)
    identity_id: Mapped[str | None] = mapped_column(Text)
    risk_score: Mapped[float | None] = mapped_column(Float)
    ttp_cluster: Mapped[str | None] = mapped_column(Text)
    blast_radius: Mapped[int | None] = mapped_column(Integer)
    recommended_playbook: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, default="OPEN")        # OPEN|APPROVED|REJECTED
    operator_id: Mapped[str | None] = mapped_column(Text)
    resolved_at: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(Text, server_default=_NOW)


class PlaybookExecution(Base):
    __tablename__ = "playbook_executions"
    execution_id: Mapped[str] = mapped_column(Text, primary_key=True)
    playbook: Mapped[str] = mapped_column(Text, nullable=False)
    identity_id: Mapped[str] = mapped_column(Text, nullable=False)
    authorisation: Mapped[str] = mapped_column(Text, nullable=False)  # autonomous|escalated
    outcome: Mapped[str] = mapped_column(Text, nullable=False)         # success|failed|pending
    reversal_state: Mapped[str | None] = mapped_column(Text)          # JSON prior state for rollback
    started_at: Mapped[str | None] = mapped_column(Text)
    finished_at: Mapped[str | None] = mapped_column(Text)


# ============ vulns ============
class VulnQueue(Base):
    __tablename__ = "vuln_queue"
    cve_id: Mapped[str] = mapped_column(Text, primary_key=True)      # REAL CVE ids only
    cvss: Mapped[float | None] = mapped_column(Float)
    affected_products: Mapped[str | None] = mapped_column(Text)      # JSON
    identity_risk_weight: Mapped[float | None] = mapped_column(Float)
    priority_rank: Mapped[int | None] = mapped_column(Integer)
    remediation_guidance: Mapped[str | None] = mapped_column(Text)
    computed_at: Mapped[str | None] = mapped_column(Text)


# ============ twin ============
class Simulation(Base):
    __tablename__ = "simulations"
    simulation_id: Mapped[str] = mapped_column(Text, primary_key=True)
    request_json: Mapped[str] = mapped_column(Text, nullable=False)
    result_json: Mapped[str | None] = mapped_column(Text)            # SimulationResult when done
    status: Mapped[str] = mapped_column(Text, default="running")     # running|done|failed
    created_at: Mapped[str] = mapped_column(Text, server_default=_NOW)


# ============ EVOLVE (Layer 6) ============
class AlertFeedback(Base):
    __tablename__ = "alert_feedback"
    event_id: Mapped[str] = mapped_column(Text, ForeignKey("anomaly_events.event_id"), primary_key=True)
    verdict: Mapped[str] = mapped_column(Text, nullable=False)       # TP|FP
    operator_id: Mapped[str] = mapped_column(Text, nullable=False)
    ts: Mapped[str] = mapped_column(Text, server_default=_NOW)


class AttributionFeedback(Base):
    __tablename__ = "attribution_feedback"
    attribution_id: Mapped[str] = mapped_column(Text, ForeignKey("attributions.id"), primary_key=True)
    verdict: Mapped[str] = mapped_column(Text, nullable=False)       # CONFIRM|REJECT
    operator_id: Mapped[str] = mapped_column(Text, nullable=False)
    ts: Mapped[str] = mapped_column(Text, server_default=_NOW)


class ConfigVersion(Base):
    __tablename__ = "config_versions"
    version: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    config_json: Mapped[str] = mapped_column(Text, nullable=False)   # thresholds + CARW weights + efficacy
    created_by: Mapped[str] = mapped_column(Text, nullable=False)    # evolve_cycle|rollback|seed
    created_at: Mapped[str] = mapped_column(Text, server_default=_NOW)


class EvolutionLog(Base):
    __tablename__ = "evolution_log"
    event_id: Mapped[str] = mapped_column(Text, primary_key=True)
    mechanism: Mapped[str] = mapped_column(Text, nullable=False)     # E1..E5
    parameter: Mapped[str] = mapped_column(Text, nullable=False)
    before_json: Mapped[str] = mapped_column(Text, nullable=False)
    after_json: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_ids: Mapped[str] = mapped_column(Text, nullable=False)  # JSON [str]
    config_version: Mapped[int | None] = mapped_column(Integer, ForeignKey("config_versions.version"))
    ts: Mapped[str] = mapped_column(Text, server_default=_NOW)


# ============ misc ============
class DashboardEvent(Base):
    __tablename__ = "dashboard_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    ref_id: Mapped[str | None] = mapped_column(Text)
    ts: Mapped[str] = mapped_column(Text, server_default=_NOW)


class ScenarioRun(Base):
    __tablename__ = "scenario_runs"
    run_id: Mapped[str] = mapped_column(Text, primary_key=True)
    scenario: Mapped[str] = mapped_column(Text, nullable=False)
    report_json: Mapped[str] = mapped_column(Text, nullable=False)   # ScenarioRunReport
    created_at: Mapped[str] = mapped_column(Text, server_default=_NOW)
