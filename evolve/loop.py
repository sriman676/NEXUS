"""EVOLVE cycle runner + snapshotting (docs/EVOLVE.md §3).

One cycle: collect feedback since last run → run E1..E5 where signals exist → write an
EvolutionEvent per change → snapshot config to config_versions → append hash-chained audit.
Every mutation is bounded (engine), reversible (snapshot), audited (chain), freezable (enabled).
"""
from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone

from db.models import (AlertFeedback, Attribution, AttributionFeedback, ConfigVersion,
                       EvolutionLog, IdentityRiskHistory, PlaybookExecution)
from evolve.engine import cohort_of
from playbooks.audit import append_audit

log = logging.getLogger("nexus.evolve.loop")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class EvolveLoop:
    """Bound to the running engine + session_factory + chroma. Cheap to construct per request;
    persistent state (version, cycle_count, processed set) lives on engine.live_config."""

    def __init__(self, engine, session_factory, chroma=None):
        self.engine = engine
        self.lc = engine.live_config
        self.session_factory = session_factory
        self.chroma = chroma
        # ponytail: in-memory processed set (single server process). Add a DB 'processed' flag
        # only if feedback must survive a restart mid-demo — not needed for the A/B beat.
        if not hasattr(self.lc, "processed_feedback"):
            self.lc.processed_feedback = set()

    # ---------- cycle ----------
    def run_cycle(self) -> dict:
        if not self.lc.enabled:
            log.info("evolve cycle skipped — FROZEN")
            return {"skipped": "frozen", "cycle_count": self.lc.cycle_count,
                    "config_version": self.lc.version}
        changes: list[dict] = []
        with self.session_factory() as s:
            changes += self._e1_thresholds(s)
            changes += self._e2_weights(s)
            self._e4_efficacy(s)                 # recomputed each cycle (idempotent)
            incidents = self._e5_writeback(s)
            version = self._snapshot(s, "evolve_cycle")
            self._persist_events(s, changes, version)
            self._audit(s, changes, version, incidents)
            s.commit()
        self.lc.cycle_count += 1
        log.info("evolve cycle done: %d changes, %d incidents, config v%d",
                 len(changes), incidents, version)
        return {"cycle_count": self.lc.cycle_count, "config_version": version,
                "changes": changes, "incidents_written": incidents}

    # ---------- E1 ----------
    def _e1_thresholds(self, s) -> list[dict]:
        rows = [r for r in s.query(AlertFeedback).all()
                if f"alert:{r.event_id}" not in self.lc.processed_feedback]
        if not rows:
            return []
        by_cohort: dict[str, list[str]] = {}
        for r in rows:
            self.lc.processed_feedback.add(f"alert:{r.event_id}")
            by_cohort.setdefault(cohort_of(_alert_identity(s, r.event_id)), []).append(r.verdict)
        out = []
        for cohort, verdicts in by_cohort.items():
            fp = sum(1 for v in verdicts if v == "FP")
            fp_rate = fp / len(verdicts)
            before, after = self.lc.tune_threshold(cohort, fp_rate, fn_flag=False)
            if before != after:
                out.append({"mechanism": "E1", "parameter": f"threshold[{cohort}]",
                            "before": before, "after": after,
                            "evidence": [f"alert:{r.event_id}" for r in rows]})
        return out

    # ---------- E2 ----------
    def _e2_weights(self, s) -> list[dict]:
        rows = [r for r in s.query(AttributionFeedback).all()
                if f"attr:{r.attribution_id}" not in self.lc.processed_feedback]
        out = []
        for r in rows:
            self.lc.processed_feedback.add(f"attr:{r.attribution_id}")
            attr = s.get(Attribution, r.attribution_id)
            if attr is None:
                continue
            dims = _top_dims(s, attr.identity_id)
            if not dims:
                continue
            direction = 1 if r.verdict == "CONFIRM" else -1
            before = dict(self.engine.scorer.weight_drift)
            self.lc.nudge_weights(dims, direction)
            after = dict(self.engine.scorer.weight_drift)
            if before != after:
                out.append({"mechanism": "E2", "parameter": f"carw_drift{dims}",
                            "before": before, "after": after,
                            "evidence": [f"attr:{r.attribution_id}"]})
        return out

    # ---------- E4 ----------
    def _e4_efficacy(self, s) -> None:
        self.lc.efficacy = {}
        for e in s.query(PlaybookExecution).all():
            self.lc.record_outcome(e.playbook, e.outcome == "success")

    # ---------- E5 ----------
    def _e5_writeback(self, s) -> int:
        rows = [r for r in s.query(AttributionFeedback).filter_by(verdict="CONFIRM").all()
                if f"e5:{r.attribution_id}" not in self.lc.processed_feedback]
        written = 0
        for r in rows:
            self.lc.processed_feedback.add(f"e5:{r.attribution_id}")
            attr = s.get(Attribution, r.attribution_id)
            if attr is None:
                continue
            if self._write_incident(s, attr):
                written += 1
        return written

    def _write_incident(self, s, attr) -> bool:
        if self.chroma is None:
            return False
        try:
            tids = [c.get("id") for c in json.loads(attr.ttp_cluster or "[]")]
            pb = _effective_playbook(s, attr.identity_id)
            role = self.engine.graph.g.nodes.get(attr.identity_id, {}).get("role", "unknown")
            doc = (f"Confirmed incident: identity {attr.identity_id} (role {role}) at stage "
                   f"{attr.kill_chain_stage}; techniques {', '.join(t for t in tids if t)}; "
                   f"effective response {pb}. Campaign {attr.campaign_id}.")
            meta = {"identity": attr.identity_id, "role": role, "ttps": ",".join(t for t in tids if t),
                    "stage": attr.kill_chain_stage or "Unknown", "playbook": pb or "none",
                    "closed_at": _now()}
            self.chroma.upsert("nexus_incidents", [doc], [meta], [f"incident_{attr.id}"])
            return True
        except Exception:  # noqa: BLE001 — institutional memory is best-effort, never blocks a cycle
            log.exception("nexus_incidents write-back failed")
            return False

    # ---------- snapshot / audit ----------
    def _snapshot(self, s, created_by: str) -> int:
        snap = self.lc.snapshot()
        row = ConfigVersion(config_json=snap.model_dump_json(), created_by=created_by)
        s.add(row)
        s.flush()                      # populate autoincrement version
        self.lc.version = row.version
        return row.version

    def _persist_events(self, s, changes: list[dict], version: int) -> None:
        for c in changes:
            s.add(EvolutionLog(
                event_id=uuid.uuid4().hex, mechanism=c["mechanism"], parameter=c["parameter"],
                before_json=json.dumps(c["before"], default=str),
                after_json=json.dumps(c["after"], default=str),
                evidence_ids=json.dumps(c.get("evidence", [])), config_version=version))

    def _audit(self, s, changes: list[dict], version: int, incidents: int) -> None:
        append_audit(s, f"evolve_cycle_v{version}", {
            "kind": "evolution_cycle", "config_version": version,
            "changes": [{"m": c["mechanism"], "p": c["parameter"]} for c in changes],
            "incidents_written": incidents, "ts": _now()})

    # ---------- rollback / freeze ----------
    def rollback(self, version: int) -> dict:
        with self.session_factory() as s:
            row = s.get(ConfigVersion, version)
            if row is None:
                raise ValueError(f"config version {version} not found")
            self.lc.restore(json.loads(row.config_json))
            new_v = self._snapshot(s, f"rollback_to_{version}")
            self._audit(s, [{"mechanism": "R", "parameter": f"rollback_to_{version}"}], new_v, 0)
            s.commit()
        return {"restored_from": version, "new_config_version": new_v}

    def set_enabled(self, enabled: bool) -> dict:
        self.lc.enabled = enabled
        return {"enabled": enabled, "cycle_count": self.lc.cycle_count,
                "config_version": self.lc.version}


# ---------- helpers ----------
def _alert_identity(s, event_id: str) -> str:
    from db.models import AnomalyEvent
    r = s.get(AnomalyEvent, event_id)
    return r.identity_id if r else "unknown"


def _top_dims(s, identity_id: str, k: int = 2) -> list[str]:
    """Dimensions that most drove this identity's risk (weighted contribution) — E2 nudge targets."""
    r = (s.query(IdentityRiskHistory).filter_by(identity_id=identity_id)
         .order_by(IdentityRiskHistory.recorded_at.desc(), IdentityRiskHistory.id.desc()).first())
    if r is None:
        return []
    dims = json.loads(r.risk_dimensions)
    weights = json.loads(r.active_weights)
    ranked = sorted(dims, key=lambda d: -(dims[d] * weights.get(d, 0.0)))
    return ranked[:k]


def _effective_playbook(s, identity_id: str) -> str | None:
    r = (s.query(PlaybookExecution).filter_by(identity_id=identity_id, outcome="success")
         .order_by(PlaybookExecution.finished_at.desc()).first())
    return r.playbook if r else None


def reset_keeping_config(session_factory) -> None:
    """A/B beat (§6 step 4): wipe run state (events/alerts/attribution/escalations/audit) but KEEP
    config_versions + evolution_log so evolved detection config carries into scenario variant B."""
    from db.models import (AnomalyEvent, AttributionFeedback, AlertFeedback, Attribution,
                           AuditLog, DashboardEvent, EscalationQueue, IdentityRiskHistory,
                           PlaybookExecution, RawEvent, ScenarioRun)
    with session_factory() as s:
        for model in (AlertFeedback, AttributionFeedback, Attribution, AnomalyEvent, RawEvent,
                      EscalationQueue, PlaybookExecution, AuditLog, IdentityRiskHistory,
                      DashboardEvent, ScenarioRun):
            s.query(model).delete()
        s.commit()
