"""Response Agent — deterministic rule-based selection + blast-radius gate (docs/AGENTS.md §3).

LLM is used ONLY for the human-readable incident summary, never to choose or gate actions.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from agents.base import BaseAgent, PipelineState
from core.features import extract_features, FEATURE_COLUMNS
from playbooks import PLAYBOOK_REGISTRY, get_playbook

log = logging.getLogger("nexus.agent.response")


def _flags(event: dict) -> dict:
    v = extract_features(event)[0]
    idx = {c: i for i, c in enumerate(FEATURE_COLUMNS)}
    return {"new_device_flag": v[idx["new_device_flag"]] >= 1,
            "exfil_ratio": float(v[idx["exfil_ratio"]])}


class ResponseAgent(BaseAgent):
    name = "response_agent"

    def __init__(self, engine, llm_client, session_factory, settings):
        self.engine = engine
        self.llm = llm_client
        self.session_factory = session_factory
        self.settings = settings

    def _select(self, risk_level: str, flags: dict, identity_blast: int) -> tuple[str, bool]:
        """Return (playbook_name, add_snapshot). 'escalate_human'/'monitor_enhanced' are terminal."""
        limit = self.settings.blast_radius_limit
        if risk_level == "CRITICAL":
            return ("isolate_endpoint", True) if identity_blast <= limit else ("escalate_human", False)
        if risk_level == "HIGH":
            if flags["new_device_flag"]:
                return ("revoke_credential", False)
            if flags["exfil_ratio"] > 2.0:
                return ("block_ip", True)
            return ("revoke_credential", False)
        return ("monitor_enhanced", False)   # MEDIUM/LOW

    async def run(self, state: PipelineState) -> PipelineState:
        if state.anomaly_event is None or state.risk is None:
            return state
        try:
            risk = state.risk
            identity_id = state.identity_id
            flags = _flags(state.raw_event)
            identity_blast = risk.blast_radius
            selected, add_snapshot = self._select(risk.risk_level, flags, identity_blast)

            if selected == "monitor_enhanced":
                state.playbook_selected = "monitor_enhanced"
                await self._summary(state, ["monitor_enhanced"], [])
                return state

            # blast-radius gate (single source of truth: AGENTS.md §3)
            pb_blast = PLAYBOOK_REGISTRY[selected].blast_radius
            auto = (risk.composite_score > self.settings.risk_high_threshold
                    and pb_blast <= self.settings.auto_playbook_blast_max
                    and identity_blast <= self.settings.blast_radius_limit
                    and selected != "escalate_human")

            context = self._context(state, flags, "autonomous" if auto else "escalated", selected)
            executed, pending = [], []
            if auto:
                if add_snapshot:
                    self._execute("snapshot_state", identity_id, context)
                    executed.append("snapshot_state")
                res = self._execute(selected, identity_id, context)
                executed.append(selected)
                state.playbook_selected = selected
                state.playbook_result = res
            else:
                self._execute("escalate_human", identity_id, context)
                self._enqueue_escalation(state, selected)
                state.escalate = True
                state.playbook_selected = "escalate_human"
                pending.append(selected)

            await self._summary(state, executed, pending)
            log.info("response identity=%s selected=%s auto=%s", identity_id, selected, auto)
        except Exception as e:  # noqa: BLE001 — a failed response never loses the alert
            state.errors.append({"agent": self.name, "error": str(e)})
            log.exception("response agent failed")
        return state

    def _context(self, state: PipelineState, flags: dict, authorisation: str, recommended: str) -> dict:
        identity_id = state.identity_id
        devices = [n for n in self.engine.graph.g.successors(identity_id)
                   if self.engine.graph.g.nodes[n].get("node_type") == "device"] \
            if identity_id in self.engine.graph.g else []
        return {
            "event_id": state.anomaly_event.event_id,
            "event_ts": state.raw_event.get("ts"),
            "devices": devices,
            "src_ips": [state.raw_event.get("src_ip")] if state.raw_event.get("src_ip") else [],
            "active_sessions": 1,
            "risk_breakdown": state.risk.dimension_breakdown,
            "authorisation": authorisation,
            "recommended_playbook": recommended,
        }

    def _execute(self, name: str, identity_id: str, context: dict) -> dict:
        with self.session_factory() as s:
            pb = get_playbook(name, s, self.engine)
            res = pb.execute(identity_id, context)
            self._persist_execution(s, res)
            return res

    def _persist_execution(self, session, res: dict) -> None:
        from db.models import PlaybookExecution
        session.add(PlaybookExecution(
            execution_id=res["execution_id"], playbook=res["playbook"],
            identity_id=res["identity_id"], authorisation=res["authorisation"],
            outcome=res["outcome"], reversal_state=json.dumps(res.get("reversal_state", {})),
            started_at=res.get("started_at"), finished_at=res.get("finished_at")))
        session.commit()

    def _enqueue_escalation(self, state: PipelineState, recommended: str) -> None:
        from db.models import EscalationQueue
        with self.session_factory() as s:
            esc_id = f"{state.anomaly_event.event_id}_esc"
            if s.get(EscalationQueue, esc_id):
                return
            ttps = [c["id"] for c in (state.attribution.ttp_cluster if state.attribution else [])]
            s.add(EscalationQueue(
                escalation_id=esc_id, identity_id=state.identity_id,
                risk_score=state.risk.composite_score, ttp_cluster=json.dumps(ttps),
                blast_radius=state.risk.blast_radius, recommended_playbook=recommended,
                status="OPEN"))
            s.commit()

    async def _summary(self, state: PipelineState, executed: list[str], pending: list[str]) -> None:
        try:
            ttps = [c["id"] for c in (state.attribution.ttp_cluster if state.attribution else [])]
            resp = await self.llm.complete("incident_summary", {
                "identity": state.identity_id,
                "assets": self.engine.graph.get_access_scope(state.identity_id)["systems"][:5],
                "techniques": ttps, "auto_actions": executed, "pending_actions": pending})
            if state.playbook_result is None:
                state.playbook_result = {}
            state.playbook_result["incident_summary"] = resp.parsed or {"summary": resp.text}
        except Exception:  # noqa: BLE001
            pass
