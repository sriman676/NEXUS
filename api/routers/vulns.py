"""Vulns router (docs/API.md §6)."""
from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends

from api.deps import Context, get_ctx
from agents.vuln_agent import affected_devices, standing_risk_level

router = APIRouter()
TAG = "vulns"


@router.get("/vulns/queue")
def queue(ctx: Context = Depends(get_ctx)):
    from db.models import VulnQueue
    with ctx.session_factory() as s:
        rows = s.query(VulnQueue).order_by(VulnQueue.priority_rank.asc()).all()
        return [{"cve_id": r.cve_id, "cvss": r.cvss,
                 "identity_risk_weight": r.identity_risk_weight, "priority_rank": r.priority_rank,
                 "affected_products": json.loads(r.affected_products or "[]"),
                 "remediation_guidance": r.remediation_guidance} for r in rows]


@router.post("/vulns/refresh")
async def refresh(background: BackgroundTasks, ctx: Context = Depends(get_ctx)):
    background.add_task(ctx.orchestrator.run_vuln_cycle)
    return {"job_id": uuid.uuid4().hex[:12], "status": "scheduled"}


@router.get("/vulns/identity/{identity_id}/exposure")
def exposure(identity_id: str, ctx: Context = Depends(get_ctx)):
    """CVEs affecting a node this identity sits on (exploitable-by) or can reach."""
    graph = ctx.engine.graph
    if identity_id not in graph.g:
        return {"identity_id": identity_id, "risk_level": "UNKNOWN", "cves": []}
    on = {n for n in graph.g.successors(identity_id)}
    reach = set(graph.get_identity_neighbours(identity_id, 2))
    vuln = ctx.agents["vuln_agent"]
    out = []
    for cve in vuln.load_cves():
        nodes = set(affected_devices(cve, graph))
        if not nodes:
            continue
        rel = "exploitable_by" if nodes & on else ("reachable" if nodes & reach else None)
        if rel:
            out.append({"cve_id": cve["cve_id"], "cvss": cve["cvss"], "relation": rel,
                        "affected_nodes": sorted(nodes & (on | reach))})
    out.sort(key=lambda c: (c["relation"] != "exploitable_by", -c["cvss"]))
    return {"identity_id": identity_id, "risk_level": standing_risk_level(identity_id, graph),
            "cves": out[:25]}
