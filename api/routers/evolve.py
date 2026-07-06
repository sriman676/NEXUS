"""EVOLVE + feedback routes (docs/EVOLVE.md §4) — real self-evolving loop (P9).

Feedback endpoints record analyst verdicts; the cycle endpoint runs the five bounded
mechanisms. All state lives on ctx.engine.live_config (the running singleton); the EvolveLoop
is a thin, per-request binder over it.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends, HTTPException

from api.deps import Context, get_ctx
from evolve.loop import EvolveLoop

router = APIRouter()
TAG = "evolve"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _loop(ctx: Context) -> EvolveLoop:
    return EvolveLoop(ctx.engine, ctx.session_factory, ctx.chroma)


@router.post("/feedback/alert/{event_id}")
def feedback_alert(event_id: str, body: dict = Body(...), ctx: Context = Depends(get_ctx)):
    verdict = (body or {}).get("verdict", "").upper()
    if verdict not in ("TP", "FP"):
        raise HTTPException(422, "verdict must be TP or FP")
    from db.models import AlertFeedback, AnomalyEvent
    with ctx.session_factory() as s:
        if s.get(AnomalyEvent, event_id) is None:
            raise HTTPException(404, f"alert {event_id} not found")
        row = s.get(AlertFeedback, event_id) or AlertFeedback(event_id=event_id)
        row.verdict = verdict
        row.operator_id = (body or {}).get("operator_id", "analyst")
        row.ts = _now()
        s.merge(row)
        s.commit()
    return {"event_id": event_id, "verdict": verdict, "recorded": True}


@router.post("/feedback/attribution/{attribution_id}")
def feedback_attribution(attribution_id: str, body: dict = Body(...), ctx: Context = Depends(get_ctx)):
    verdict = (body or {}).get("verdict", "").upper()
    if verdict not in ("CONFIRM", "REJECT"):
        raise HTTPException(422, "verdict must be CONFIRM or REJECT")
    from db.models import Attribution, AttributionFeedback
    with ctx.session_factory() as s:
        if s.get(Attribution, attribution_id) is None:
            raise HTTPException(404, f"attribution {attribution_id} not found")
        row = s.get(AttributionFeedback, attribution_id) or AttributionFeedback(attribution_id=attribution_id)
        row.verdict = verdict
        row.operator_id = (body or {}).get("operator_id", "analyst")
        row.ts = _now()
        s.merge(row)
        s.commit()
    return {"attribution_id": attribution_id, "verdict": verdict, "recorded": True}


@router.get("/evolve/log")
def evolve_log(limit: int = 50, ctx: Context = Depends(get_ctx)):
    from db.models import EvolutionLog
    with ctx.session_factory() as s:
        rows = s.query(EvolutionLog).order_by(EvolutionLog.ts.desc(),
                                              EvolutionLog.event_id.desc()).limit(limit).all()
        return [{"event_id": r.event_id, "mechanism": r.mechanism, "parameter": r.parameter,
                 "before": json.loads(r.before_json), "after": json.loads(r.after_json),
                 "evidence_ids": json.loads(r.evidence_ids), "config_version": r.config_version,
                 "ts": r.ts} for r in rows]


@router.get("/evolve/status")
def evolve_status(ctx: Context = Depends(get_ctx)):
    lc = ctx.engine.live_config
    return {"enabled": lc.enabled, "cycle_count": lc.cycle_count,
            "current_config_version": lc.version, "drift_summary": lc.drift_summary()}


@router.post("/evolve/cycle")
def evolve_cycle(ctx: Context = Depends(get_ctx)):
    return _loop(ctx).run_cycle()


@router.post("/evolve/rollback/{config_version}")
def evolve_rollback(config_version: int, ctx: Context = Depends(get_ctx)):
    try:
        return _loop(ctx).rollback(config_version)
    except ValueError as e:
        raise HTTPException(404, str(e))


@router.post("/evolve/freeze")
def evolve_freeze(ctx: Context = Depends(get_ctx)):
    return _loop(ctx).set_enabled(False)


@router.post("/evolve/unfreeze")
def evolve_unfreeze(ctx: Context = Depends(get_ctx)):
    return _loop(ctx).set_enabled(True)
