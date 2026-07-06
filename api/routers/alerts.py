"""Alerts / anomaly + the demo replay button (docs/API.md §3)."""
from __future__ import annotations

import json
import os

from fastapi import APIRouter, Depends, HTTPException

from api.deps import Context, get_ctx

router = APIRouter()
TAG = "alerts"

_LEVEL_ORD = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
METRICS_PATH = "data/metrics.json"


def _row(r) -> dict:
    return {"event_id": r.event_id, "identity_id": r.identity_id, "anomaly_score": r.anomaly_score,
            "risk_level": r.risk_level, "top_features": json.loads(r.top_features), "ts": r.ts}


@router.get("/alerts")
def list_alerts(limit: int = 50, risk_level: str | None = None, ctx: Context = Depends(get_ctx)):
    from db.models import AnomalyEvent
    with ctx.session_factory() as s:
        q = s.query(AnomalyEvent)
        if risk_level:
            q = q.filter(AnomalyEvent.risk_level == risk_level)
        rows = q.order_by(AnomalyEvent.ts.desc()).limit(limit).all()
    return [_row(r) for r in rows]


@router.get("/alerts/{event_id}")
def get_alert(event_id: str, ctx: Context = Depends(get_ctx)):
    from db.models import AnomalyEvent
    with ctx.session_factory() as s:
        r = s.get(AnomalyEvent, event_id)
    if r is None:
        raise HTTPException(404, f"alert {event_id} not found")
    return _row(r)


@router.post("/simulate/attack")
async def simulate_attack(scenario: str = "silent_vault", ctx: Context = Depends(get_ctx)):
    """Replays Operation SILENT VAULT end-to-end — THE demo button."""
    report = await ctx.orchestrator.replay_scenario(scenario)
    from db.models import AnomalyEvent
    with ctx.session_factory() as s:
        levels = [r.risk_level for r in s.query(AnomalyEvent.risk_level).all()]
    triggered = max(levels, key=lambda x: _LEVEL_ORD.get(x, 0)) if levels else "LOW"
    return {"scenario_id": f"{scenario}_{report.determinism_hash()[:12]}",
            "triggered_risk_level": triggered, "summary": report.summary}


@router.get("/metrics")
def metrics(ctx: Context = Depends(get_ctx)):
    if not os.path.exists(METRICS_PATH):
        return {"available": False, "detail": "run eval/run_benchmarks.py (P10)"}
    with open(METRICS_PATH, encoding="utf-8") as f:
        return {"available": True, **json.load(f)}
