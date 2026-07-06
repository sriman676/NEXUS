"""Content-hash artifact cache (ecc:content-hash-cache-pattern).

Cache key = SHA-256 of the *inputs* that determine the artifact (config, not a path),
so identical config → cache hit (fast), any config change → automatic invalidation.
Keeps builder functions pure; caching is a separate service layer. Corruption → miss.
This is what makes every run after the first progressively faster.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from typing import Callable

import joblib

log = logging.getLogger("nexus.cache")

CACHE_VERSION = 1   # bump to invalidate all cached artifacts after a format change
_DEFAULT_DIR = "models/cache"


def content_hash(payload) -> str:
    """SHA-256 of a canonical JSON view of the inputs."""
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def cached_artifact(key: str, builder: Callable, *, cache_dir: str = _DEFAULT_DIR,
                    enabled: bool = True) -> tuple[object, bool, float]:
    """Return (artifact, cache_hit, seconds). Builder is pure and cache-unaware."""
    t0 = time.time()
    path = os.path.join(cache_dir, f"{key}.joblib")
    if enabled and os.path.exists(path):
        try:
            art = joblib.load(path)
            dt = time.time() - t0
            log.info("cache HIT %s (%.2fs)", key[:12], dt)
            return art, True, dt
        except Exception as e:  # noqa: BLE001 — corruption → treat as miss, rebuild
            log.warning("cache corrupt %s (%s); rebuilding", key[:12], e)
    art = builder()
    if enabled:
        os.makedirs(cache_dir, exist_ok=True)
        try:
            joblib.dump(art, path)
        except Exception as e:  # noqa: BLE001
            log.warning("cache write failed %s (%s)", key[:12], e)
    dt = time.time() - t0
    log.info("cache MISS %s (%.2fs)", key[:12], dt)
    return art, False, dt
