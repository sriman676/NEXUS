"""Identities router (docs/API.md §2)."""
from __future__ import annotations

import json

from fastapi import APIRouter, Body, Depends, HTTPException

from api.deps import Context, get_ctx
from core.risk_scorer import RiskScore

router = APIRouter()
TAG = "identities"


@router.get("/identities", response_model=list[RiskScore])
def list_identities(threshold: float = 0.65, ctx: Context = Depends(get_ctx)):
    g = ctx.engine.graph.g
    out = [ctx.engine.get_identity_risk(n) for n, d in g.nodes(data=True)
           if d.get("node_type") in ("user", "service_account")]
    return sorted([r for r in out if r.composite_score >= threshold],
                  key=lambda r: r.composite_score, reverse=True)


@router.get("/identities/{identity_id}/risk", response_model=RiskScore)
def identity_risk(identity_id: str, ctx: Context = Depends(get_ctx)):
    if identity_id not in ctx.engine.graph.g:
        raise HTTPException(404, f"identity {identity_id} not found")
    return ctx.engine.get_identity_risk(identity_id)


@router.get("/identities/{identity_id}/graph")
def identity_graph(identity_id: str, depth: int = 2, ctx: Context = Depends(get_ctx)):
    g = ctx.engine.graph.g
    if identity_id not in g:
        raise HTTPException(404, f"identity {identity_id} not found")
    keep = set(ctx.engine.graph.get_identity_neighbours(identity_id, depth)) | {identity_id}
    nodes = [{"id": n, **{k: v for k, v in g.nodes[n].items()}} for n in keep]
    edges = [{"from": u, "to": v, "edge_type": g.edges[u, v].get("edge_type")}
             for u, v in g.edges() if u in keep and v in keep]
    return {"nodes": nodes, "edges": edges}


@router.get("/identities/{identity_id}/history")
def identity_history(identity_id: str, hours: int = 24, ctx: Context = Depends(get_ctx)):
    from db.models import IdentityRiskHistory
    with ctx.session_factory() as s:
        rows = (s.query(IdentityRiskHistory).filter_by(identity_id=identity_id)
                .order_by(IdentityRiskHistory.id.desc()).limit(500).all())
    return [{"risk_score": r.risk_score, "risk_level": r.risk_level, "recorded_at": r.recorded_at,
             "dimensions": json.loads(r.risk_dimensions)} for r in reversed(rows)]


@router.post("/identities/event", response_model=RiskScore)
async def process_event(event: dict = Body(...), ctx: Context = Depends(get_ctx)):
    state = await ctx.orchestrator.process_event(event)
    if state.risk is None:
        raise HTTPException(422, "event could not be scored")
    return state.risk
