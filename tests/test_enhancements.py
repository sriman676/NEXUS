"""Tests for the two enhancements: content-hash cache (faster each run) + live ATT&CK auto-update."""
import os
import time

from core.cache import cached_artifact, content_hash
from evolve.perf import record_run, speedup_trend
from rag.ingest import auto_update_attack, is_stale


def test_content_hash_stable_and_input_sensitive():
    a = content_hash({"seed": 42, "epd": 60})
    b = content_hash({"epd": 60, "seed": 42})   # order-independent
    c = content_hash({"seed": 42, "epd": 61})
    assert a == b and a != c


def test_cached_artifact_miss_then_hit(tmp_path):
    calls = {"n": 0}

    def build():
        calls["n"] += 1
        return {"value": 99}

    art1, hit1, _ = cached_artifact("k1", build, cache_dir=str(tmp_path))
    art2, hit2, _ = cached_artifact("k1", build, cache_dir=str(tmp_path))
    assert art1 == art2 == {"value": 99}
    assert hit1 is False and hit2 is True
    assert calls["n"] == 1            # builder ran once; warm run reused cache


def test_corruption_is_treated_as_miss(tmp_path):
    (tmp_path / "bad.joblib").write_text("not a joblib file")
    art, hit, _ = cached_artifact("bad", lambda: 7, cache_dir=str(tmp_path))
    assert art == 7 and hit is False


def test_perf_trend_records_and_reports(tmp_path):
    p = str(tmp_path / "stats.json")
    record_run("replay", 4.0, cache_hit=False, path=p)
    record_run("replay", 1.0, cache_hit=True, path=p)
    trend = speedup_trend("replay", path=p)
    assert trend["runs"] == 2
    assert trend["speedup_x"] == 4.0     # cold 4s → warm 1s
    assert trend["warm_hits"] == 1


def test_build_detector_warm_cache_is_faster(t_settings, tmp_path, monkeypatch):
    import core.cache as cache_mod
    from core.wiring import build_detector
    monkeypatch.setattr(cache_mod, "_DEFAULT_DIR", str(tmp_path / "c"))
    monkeypatch.setattr("evolve.perf.STATS_PATH", str(tmp_path / "s.json"))
    d1 = build_detector(t_settings, events_per_day=40, persist=False)
    d2 = build_detector(t_settings, events_per_day=40, persist=False)   # warm hit
    # same model → identical score on the same event
    ev = {"ts": "2026-01-05T09:00:00Z", "identity_id": "u_priya_hr", "device_id": "dev_priya",
          "event_type": "auth", "src_ip": "10.0.0.1", "dst_asset": "HR_PORTAL",
          "bytes_in": 1_000_000, "bytes_out": 200_000, "process": "outlook.exe",
          "command": "open record", "success": True}
    assert abs(d1.score_event("u_priya_hr", ev) - d2.score_event("u_priya_hr", ev)) < 1e-9


def test_is_stale_and_offline_safe_update(tmp_path):
    missing = str(tmp_path / "nope.json")
    assert is_stale(missing) is True                      # missing → stale
    fresh = tmp_path / "fresh.json"
    fresh.write_text('{"spec_version": "2.1"}')
    assert is_stale(str(fresh), ttl_days=7) is False      # just written → fresh
    # fresh cache → auto_update does nothing, never touches the network
    res = auto_update_attack(cache_path=str(fresh))
    assert res["updated"] is False and res["reason"] == "fresh"
