"""Performance self-improvement tracker (EVOLVE mechanism E6 — perf, docs/EVOLVE.md spirit).

Records per-run durations + cache-hit flags to data/run_stats.json. Because warm runs
reuse the content-hash artifact cache (core/cache.py), each run after the first is
faster; this module measures that trend so the dashboard/eval can prove it and the
self-evolving loop can act on it (e.g. keep caches warm, prefer cohort baselines).
Honest: the speed-up is cold→warm cache reuse, not a perpetual-motion claim.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

STATS_PATH = "data/run_stats.json"
_MAX = 200   # keep last N runs


def _load(path: str) -> list[dict]:
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except Exception:  # noqa: BLE001
            return []
    return []


def record_run(phase: str, seconds: float, cache_hit: bool, path: str = STATS_PATH) -> dict:
    runs = _load(path)
    entry = {"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
             "phase": phase, "seconds": round(seconds, 3), "cache_hit": bool(cache_hit)}
    runs.append(entry)
    runs = runs[-_MAX:]
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(runs, f, indent=2)
    return entry


def speedup_trend(phase: str, path: str = STATS_PATH) -> dict:
    """Compare the first (cold) run to the latest for a phase → measurable improvement."""
    runs = [r for r in _load(path) if r["phase"] == phase]
    if len(runs) < 1:
        return {"phase": phase, "runs": 0}
    first, last = runs[0]["seconds"], runs[-1]["seconds"]
    speedup = round(first / last, 2) if last > 0 else 1.0
    return {"phase": phase, "runs": len(runs), "cold_s": first, "latest_s": last,
            "speedup_x": speedup, "warm_hits": sum(1 for r in runs if r["cache_hit"])}
