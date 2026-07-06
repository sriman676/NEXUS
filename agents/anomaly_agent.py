"""Anomaly Agent — pure ML, no LLM (docs/AGENTS.md §1)."""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone

from agents.base import AnomalyEvent, BaseAgent, PipelineState
from core.features import FEATURE_COLUMNS

log = logging.getLogger("nexus.agent.anomaly")


def event_id_for(raw_event: dict) -> str:
    return hashlib.sha256(
        json.dumps(raw_event, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()


def _parse_ts(ts: str) -> datetime:
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except Exception:  # noqa: BLE001
        return datetime.now(timezone.utc)


class AnomalyAgent(BaseAgent):
    name = "anomaly_agent"

    def __init__(self, engine, session_factory, settings):
        self.engine = engine
        self.session_factory = session_factory
        self.settings = settings

    async def run(self, state: PipelineState) -> PipelineState:
        try:
            raw = state.raw_event
            identity_id = raw.get("identity_id") or "unknown_entity"
            state.identity_id = identity_id
            if identity_id not in self.engine.graph.g:
                self.engine.graph.add_identity("user", identity_id,
                                               {"user_id": identity_id, "role": "unknown",
                                                "department": "?", "clearance_level": "LOW"})
            risk = self.engine.process_event(raw)
            state.risk = risk
            anomaly = risk.dimension_breakdown["behavioural_anomaly"]
            eid = event_id_for(raw)
            self._persist_raw(eid, raw)
            lc = getattr(self.engine, "live_config", None)
            threshold = lc.threshold_for(identity_id) if lc else self.settings.anomaly_threshold
            if anomaly > threshold:
                contribs = self.engine.detector.contributors(identity_id, raw, k=3)
                top = [(FEATURE_COLUMNS[i], z) for i, z in contribs]
                ev = AnomalyEvent(event_id=eid, identity_id=identity_id, anomaly_score=anomaly,
                                  risk_level=risk.risk_level, top_features=top,
                                  timestamp=_parse_ts(raw.get("ts", "")), source_event=raw)
                state.anomaly_event = ev
                self._persist_anomaly(ev)
                log.info("anomaly identity=%s score=%.3f level=%s", identity_id, anomaly, risk.risk_level)
        except Exception as e:  # noqa: BLE001 — never raise through the pipeline
            state.errors.append({"agent": self.name, "error": str(e)})
            log.exception("anomaly agent failed")
        return state

    def _persist_raw(self, eid: str, raw: dict) -> None:
        from db.models import RawEvent
        with self.session_factory() as s:
            if s.get(RawEvent, eid):
                return
            s.add(RawEvent(event_id=eid, identity_id=raw.get("identity_id"),
                           device_id=raw.get("device_id"), ts=raw.get("ts", ""),
                           event_type=raw.get("event_type"), payload=json.dumps(raw, default=str)))
            s.commit()

    def _persist_anomaly(self, ev: AnomalyEvent) -> None:
        from db.models import AnomalyEvent as AnomalyRow
        with self.session_factory() as s:
            if s.get(AnomalyRow, ev.event_id):
                return
            s.add(AnomalyRow(event_id=ev.event_id, identity_id=ev.identity_id,
                             anomaly_score=ev.anomaly_score, risk_level=ev.risk_level,
                             top_features=json.dumps(ev.top_features), ts=raw_ts(ev),
                             source_event_id=ev.event_id))
            s.commit()


def raw_ts(ev: AnomalyEvent) -> str:
    return ev.source_event.get("ts", ev.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"))
