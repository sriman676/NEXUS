"""EVOLVE data contracts (docs/EVOLVE.md §3). Pydantic for API/log I/O."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class EvolutionEvent(BaseModel):
    event_id: str
    mechanism: str                        # E1..E5
    parameter: str
    before: float | dict
    after: float | dict
    evidence_ids: list[str] = []
    config_version: int
    ts: datetime


class ConfigSnapshot(BaseModel):
    """The full mutable-config surface EVOLVE adapts — everything else is immutable at runtime."""
    version: int = 0
    thresholds: dict[str, float] = {}     # cohort_key -> anomaly threshold (sparse; miss => base)
    weight_drift: dict[str, float] = {}   # CARW dimension -> signed drift from base (bounded ±cap)
    efficacy: dict[str, dict] = {}        # playbook -> {successes, executions}
