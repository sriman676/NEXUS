"""EVOLVE + feedback routes (docs/EVOLVE.md §4). STUBS until P9 — return 501 by contract.

The P8 dashboard wires its TP/FP + CONFIRM/REJECT buttons and page-7 status strip against
these paths; P9 replaces the bodies with the real self-evolving loop.
"""
from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse

router = APIRouter()
TAG = "evolve"

_STUB = JSONResponse(status_code=501,
                     content={"error": "not_implemented", "detail": "wired in P9 (EVOLVE)"})


@router.post("/feedback/alert/{event_id}")
def feedback_alert(event_id: str, body: dict | None = None):
    return _STUB


@router.post("/feedback/attribution/{attribution_id}")
def feedback_attribution(attribution_id: str, body: dict | None = None):
    return _STUB


@router.get("/evolve/log")
def evolve_log(limit: int = 50):
    return _STUB


@router.get("/evolve/status")
def evolve_status():
    return _STUB


@router.post("/evolve/cycle")
def evolve_cycle():
    return _STUB


@router.post("/evolve/rollback/{config_version}")
def evolve_rollback(config_version: int):
    return _STUB


@router.post("/evolve/freeze")
def evolve_freeze():
    return _STUB


@router.post("/evolve/unfreeze")
def evolve_unfreeze():
    return _STUB
