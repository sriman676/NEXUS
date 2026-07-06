"""Digital Twin router (docs/API.md §7). Simulation is fast → run inline, read back by id."""
from __future__ import annotations

import json

from fastapi import APIRouter, Body, Depends, HTTPException

from api.deps import Context, get_ctx

router = APIRouter()
TAG = "twin"


@router.post("/twin/simulate")
async def simulate(req: dict = Body(...), ctx: Context = Depends(get_ctx)):
    if not req.get("entry_identity"):
        raise HTTPException(422, "entry_identity is required")
    result = await ctx.orchestrator.run_twin(req)
    return {"simulation_id": result.scenario_id}


@router.get("/twin/simulate/{simulation_id}")
def get_simulation(simulation_id: str, ctx: Context = Depends(get_ctx)):
    from db.models import Simulation
    with ctx.session_factory() as s:
        row = s.get(Simulation, simulation_id)
    if row is None:
        raise HTTPException(404, f"simulation {simulation_id} not found")
    if row.status != "done" or not row.result_json:
        return {"status": row.status}
    return json.loads(row.result_json)


@router.get("/twin/graph")
def twin_graph(ctx: Context = Depends(get_ctx)):
    return json.loads(ctx.engine.graph.to_json())
