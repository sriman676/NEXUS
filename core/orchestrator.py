"""Async pipeline wiring the agents (docs/ORCHESTRATOR.md). Deterministic; every hop degrade-safe."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging

from agents.anomaly_agent import event_id_for
from agents.base import PipelineState
from data import attack_scenarios
from db.models import AnomalyEvent as AnomalyRow

log = logging.getLogger("nexus.orchestrator")

_TIMEOUTS = {"anomaly_agent": 2.0, "attribution_agent": 25.0, "response_agent": 5.0}


def _base_tid(tid: str) -> str:
    """Technique-level id: T1078.004 → T1078 (sub-techniques attribute to their parent)."""
    return tid.split(".")[0]


class ScenarioRunReport:
    """Per-stage detection/attribution/action record — MTTD + precision raw material."""

    def __init__(self, scenario: str):
        self.scenario = scenario
        self.stages: dict[int, dict] = {}
        self.summary: dict = {}

    def record(self, ev: dict, state: PipelineState) -> None:
        stage = ev.get("stage")
        if stage is None:
            return
        s = self.stages.setdefault(stage, {
            "injected_ts": ev["ts"], "detected": False, "detection_ts": None,
            "attributed_ttps": [], "actions": []})
        if state.anomaly_event is not None:
            s["detected"] = True
            if s["detection_ts"] is None or ev["ts"] < s["detection_ts"]:
                s["detection_ts"] = ev["ts"]
        if state.attribution is not None:
            for t in [c["id"] for c in state.attribution.ttp_cluster]:
                if t not in s["attributed_ttps"]:
                    s["attributed_ttps"].append(t)
        if state.playbook_selected and state.playbook_selected not in s["actions"]:
            s["actions"].append(state.playbook_selected)

    def finalize(self, ground_truth: dict) -> None:
        detected = sum(1 for s in self.stages.values() if s["detected"])
        correct = 0
        total_expected = 0
        for stage, meta in ground_truth.items():
            expected = {_base_tid(t) for t in meta["expected_ttps"]}   # technique-level match
            total_expected += len(expected)
            got = {_base_tid(t) for t in self.stages.get(stage, {}).get("attributed_ttps", [])}
            correct += len(expected & got)
        self.summary = {
            "stages_total": len(ground_truth),
            "stages_detected": detected,
            "attribution_hits": correct,
            "attribution_expected": total_expected,
        }

    def to_dict(self) -> dict:
        # stable, deterministic — excludes uuids/wall-clock
        return {"scenario": self.scenario,
                "stages": {str(k): {kk: self.stages[k][kk] for kk in sorted(self.stages[k])}
                           for k in sorted(self.stages)},
                "summary": self.summary}

    def determinism_hash(self) -> str:
        return hashlib.sha256(
            json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Orchestrator:
    def __init__(self, hidra, agents: dict, session_factory):
        self.hidra = hidra
        self.agents = agents
        self.session_factory = session_factory
        self._lock = asyncio.Lock()

    async def _run_agent(self, key: str, state: PipelineState) -> PipelineState:
        try:
            return await asyncio.wait_for(self.agents[key].run(state), timeout=_TIMEOUTS[key])
        except Exception as e:  # noqa: BLE001 — timeout/failure → degrade, keep the alert
            state.errors.append({"agent": key, "error": f"timeout_or_fail: {e}"})
            return state

    async def process_event(self, raw_event: dict) -> PipelineState:
        state = PipelineState(identity_id=raw_event.get("identity_id", "unknown_entity"),
                              raw_event=raw_event)
        # idempotency: already-processed event → don't re-execute playbooks (avoid duplicate audit)
        eid = event_id_for(raw_event)
        with self.session_factory() as s:
            already = s.get(AnomalyRow, eid) is not None
        state = await self._run_agent("anomaly_agent", state)
        self._record_risk(state)
        if state.anomaly_event is None:
            return state
        if already:
            return state
        state = await self._run_agent("attribution_agent", state)
        state = await self._run_agent("response_agent", state)
        self._notify(state)
        return state

    async def replay_scenario(self, scenario_name: str = "silent_vault") -> ScenarioRunReport:
        events = attack_scenarios.load(scenario_name)
        report = ScenarioRunReport(scenario=scenario_name)
        for ev in events:
            st = await self.process_event(ev)
            report.record(ev, st)
        report.finalize(attack_scenarios.ground_truth(scenario_name))
        self._save_report(report)
        return report

    async def run_vuln_cycle(self) -> None:
        agent = self.agents.get("vuln_agent")
        if agent is None:
            return
        async with self._lock:
            await agent.run_cycle()

    async def run_twin(self, request):
        agent = self.agents.get("twin_agent")
        if agent is None:
            raise RuntimeError("twin agent not wired (P6)")
        return await agent.simulate(request)

    def _record_risk(self, state: PipelineState) -> None:
        """Persist a risk-history row so the identity sparkline (GET .../history) has data."""
        if state.risk is None:
            return
        from db.models import IdentityRiskHistory
        try:
            r = state.risk
            with self.session_factory() as s:
                s.add(IdentityRiskHistory(
                    identity_id=r.identity_id, risk_score=r.composite_score, risk_level=r.risk_level,
                    risk_dimensions=json.dumps(r.dimension_breakdown),
                    active_weights=json.dumps(r.active_weights)))
                s.commit()
        except Exception:  # noqa: BLE001 — history is telemetry, never block the pipeline
            pass

    def _notify(self, state: PipelineState) -> None:
        from db.models import DashboardEvent
        try:
            with self.session_factory() as s:
                s.add(DashboardEvent(kind="pipeline",
                                     ref_id=state.anomaly_event.event_id if state.anomaly_event else None))
                s.commit()
        except Exception:  # noqa: BLE001
            pass

    def _save_report(self, report: ScenarioRunReport) -> None:
        from db.models import ScenarioRun
        try:
            with self.session_factory() as s:
                s.add(ScenarioRun(run_id=f"{report.scenario}_{report.determinism_hash()[:12]}",
                                  scenario=report.scenario,
                                  report_json=json.dumps(report.to_dict())))
                s.commit()
        except Exception:  # noqa: BLE001
            pass
