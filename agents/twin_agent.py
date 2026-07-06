"""Digital Twin Agent — what-if attack simulation on a graph COPY (docs/AGENTS.md §5).

Never mutates the live identity graph: every simulation runs on `engine.graph.copy()`.
TTP-guided traversal (edge type → grounded ATT&CK id), impact tiers, and the money-shot
before/after — how a single control change (e.g. disable svc_backup) shrinks the attacker's
reachable crown jewels.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

import networkx as nx
from pydantic import BaseModel

from core.identity_graph import CROWN_JEWELS

log = logging.getLogger("nexus.agent.twin")

MAX_HOPS = 5
# edge type → representative ATT&CK technique (all validated in the ingested corpus)
_EDGE_TTP = {
    "LOGGED_IN_FROM": "T1078", "OWNS": "T1078", "AUTHENTICATED_BY": "T1078",
    "USES": "T1078.004", "RUNS_AS": "T1078.004",
    "CAN_REACH": "T1021", "ACCESSED": "T1005",
}


class SimulationResult(BaseModel):
    scenario_id: str
    attack_type: str
    entry_identity: str
    compromised_identities: list[str]
    traversal_path: list[dict]        # [{from, to, via_ttp}]
    impact_tier: str
    crown_jewels_reached: list[str]
    defensive_recommendations: list[str]
    breaking_playbooks: list[str]
    narrative: str
    simulated_at: datetime


def _reachable(g: nx.DiGraph, entry: str, hops: int = MAX_HOPS) -> dict[str, int]:
    if entry not in g:
        return {}
    return {n: d for n, d in nx.single_source_shortest_path_length(g, entry, cutoff=hops).items()
            if d > 0}


def _crown_reached(g: nx.DiGraph, entry: str) -> list[str]:
    return sorted(n for n in _reachable(g, entry) if n in CROWN_JEWELS)


def _path_edges(g: nx.DiGraph, entry: str, target: str) -> list[dict]:
    try:
        nodes = nx.shortest_path(g, entry, target)
    except (nx.NetworkXNoPath, nx.NodeNotFound):
        return []
    out = []
    for a, b in zip(nodes, nodes[1:]):
        et = g.edges[a, b].get("edge_type", "")
        out.append({"from": a, "to": b, "via_ttp": _EDGE_TTP.get(et, et)})
    return out


def _impact_tier(g: nx.DiGraph, reachable: dict[str, int], crown: list[str]) -> str:
    if crown:
        return "CATASTROPHIC"
    maxcrit = max((int(g.nodes[n].get("criticality", 1)) for n in reachable
                   if g.nodes[n].get("node_type") == "asset"), default=1)
    return {5: "HIGH", 4: "HIGH", 3: "MEDIUM"}.get(maxcrit, "LOW")


class TwinAgent:
    name = "twin_agent"

    def __init__(self, engine, llm_client, session_factory, settings):
        self.engine = engine
        self.llm = llm_client
        self.session_factory = session_factory
        self.settings = settings

    def load_snapshot(self, timestamp: str = "latest"):
        """In-memory COPY of the live graph — mutations here never touch production."""
        return self.engine.graph.copy()

    @staticmethod
    def configure_scenario(req: dict) -> dict:
        return {
            "attack_type": req.get("attack_type", "lateral_movement"),
            "entry_identity": req["entry_identity"],
            "target_asset": req.get("target_asset"),
            "control_change": req.get("control_change"),   # {"disable": node_id}
        }

    def _breaking_playbooks(self, g: nx.DiGraph, path: list[dict]) -> list[str]:
        nodes = {e["from"] for e in path} | {e["to"] for e in path}
        pbs = ["snapshot_state"]                            # always: preserve evidence
        if any(g.nodes.get(n, {}).get("node_type") == "service_account" for n in nodes):
            pbs.insert(0, "revoke_credential")
        if any(g.nodes.get(n, {}).get("node_type") == "device" for n in nodes):
            pbs.append("isolate_endpoint")
        return list(dict.fromkeys(pbs))

    async def simulate(self, req: dict) -> SimulationResult:
        cfg = self.configure_scenario(req)
        entry = cfg["entry_identity"]
        twin = self.load_snapshot()
        g = twin.g

        reachable = _reachable(g, entry)
        crown = _crown_reached(g, entry)
        target = cfg["target_asset"] if cfg["target_asset"] in reachable else (
            crown[0] if crown else (max(reachable, key=reachable.get) if reachable else entry))
        path = _path_edges(g, entry, target)
        compromised = [entry] + [n for n in reachable
                                 if g.nodes[n].get("node_type") in ("user", "service_account")]
        tier = _impact_tier(g, reachable, crown)

        # what-if: apply the control change on a fresh copy and measure Δ reachable crown jewels
        before, after, recs = len(crown), len(crown), []
        change = cfg["control_change"]
        if change and change.get("disable"):
            node = change["disable"]
            twin2 = self.load_snapshot()
            if node in twin2.g:
                twin2.g.remove_node(node)
            after = len(_crown_reached(twin2.g, entry))
            recs.append(f"Disabling {node} changes reachable crown jewels from {before} to {after}"
                        f" (Δ {before - after}).")

        narrative = await self._narrate(path, change, before, after)
        result = SimulationResult(
            scenario_id=req.get("scenario_id") or f"sim_{uuid.uuid4().hex[:8]}",
            attack_type=cfg["attack_type"], entry_identity=entry,
            compromised_identities=sorted(set(compromised)), traversal_path=path,
            impact_tier=tier, crown_jewels_reached=crown,
            defensive_recommendations=recs, breaking_playbooks=self._breaking_playbooks(g, path),
            narrative=narrative, simulated_at=datetime.now(timezone.utc))
        self._persist(req, result)
        log.info("twin sim entry=%s tier=%s crown=%s Δ=%d", entry, tier, crown, before - after)
        return result

    async def _narrate(self, path, change, before, after) -> str:
        try:
            resp = await self.llm.complete("twin_explain", {
                "path": [f"{e['from']}->{e['to']}" for e in path],
                "control_change": (change or {}).get("disable", "none"),
                "before": before, "after": after})
            return resp.text
        except Exception:  # noqa: BLE001 — narrative is cosmetic, never block the sim
            return "Simulation complete (narrative unavailable)."

    def _persist(self, req: dict, result: SimulationResult) -> None:
        import json as _json
        from db.models import Simulation
        with self.session_factory() as s:
            s.merge(Simulation(simulation_id=result.scenario_id, request_json=_json.dumps(req),
                               result_json=result.model_dump_json(), status="done"))
            s.commit()
