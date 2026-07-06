"""P9 EVOLVE tests (docs/TESTING.md §3-P9). Bounds fuzz + poisoning guard are non-negotiable."""
from __future__ import annotations

import random

import pytest

from agents.anomaly_agent import event_id_for
from core.risk_scorer import CARWRiskScorer, RISK_DIMENSIONS
from evolve.engine import LiveConfig, refresh_baselines, training_set
from evolve.loop import EvolveLoop, reset_keeping_config


def _lc(settings):
    sc = CARWRiskScorer()
    return LiveConfig(settings, sc), sc


# ---------- NON-NEGOTIABLE 1: 1000-cycle bounds fuzz ----------
def test_bounds_fuzz_1000_cycles(t_settings):
    lc, sc = _lc(t_settings)
    rng = random.Random(42)
    cohorts = ["HR:hr_officer", "IT:sysadmin", "OPS:operator", "default"]
    dims = list(RISK_DIMENSIONS)
    for _ in range(1000):
        lc.tune_threshold(rng.choice(cohorts), rng.random(), rng.random() < 0.5)
        lc.nudge_weights(rng.sample(dims, k=2), rng.choice([-1, 1]))
        for v in lc.thresholds.values():
            assert 0.50 <= v <= 0.80, f"threshold escaped bounds: {v}"
        for d in sc.weight_drift.values():
            assert -0.05 <= d <= 0.05, f"weight drift escaped cap: {d}"
    assert abs(sum(sc.active_weights().values()) - 1.0) < 1e-9   # always renormalised


# ---------- NON-NEGOTIABLE 2: poisoning guard ----------
def test_poisoning_guard_excludes_malicious():
    benign = {"identity_id": "u_priya_hr", "ts": "2026-01-05T09:00:00Z", "event_type": "auth"}
    malicious = {"identity_id": "u_priya_hr", "ts": "2026-01-12T02:00:00Z", "event_type": "auth"}
    events = [benign, malicious]
    feedback = {event_id_for(malicious): "MALICIOUS"}
    out = training_set(events, feedback)
    assert benign in out and malicious not in out   # confirmed-attack window never learned as normal


# ---------- regression gate rejects a model that stops flagging attacks ----------
def test_refresh_regression_gate(shared_detector):
    from data import attack_scenarios
    attack = [e for e in attack_scenarios.load("silent_vault") if e.get("label") == "malicious"]
    ok, _ = refresh_baselines(shared_detector, attack, threshold=0.0)
    assert ok                                              # real detector still flags attacks

    class Dead:                                            # a refreshed model gone blind
        def score_event(self, iid, e):
            return 0.1
    bad_ok, reason = refresh_baselines(Dead(), attack, threshold=0.65)
    assert not bad_ok and "regression" in reason           # rejected → caller keeps old model


# ---------- rollback restores exact prior config ----------
def test_rollback_restores_config(wired):
    _orch, engine, _agents, sf = wired
    loop = EvolveLoop(engine, sf, None)
    lc = engine.live_config
    lc.thresholds["HR:hr_officer"] = 0.72
    lc.nudge_weights(["privilege_level"], 1)
    good_v = loop.run_cycle()["config_version"]
    saved_thr, saved_drift = dict(lc.thresholds), dict(engine.scorer.weight_drift)

    lc.thresholds["HR:hr_officer"] = 0.55                  # drift away
    lc.nudge_weights(["privilege_level"], -1)
    loop.rollback(good_v)
    assert lc.thresholds == saved_thr
    assert engine.scorer.weight_drift == saved_drift


# ---------- freeze stops all mutation ----------
def test_freeze_stops_cycle(wired, session_factory):
    _orch, engine, _agents, sf = wired
    loop = EvolveLoop(engine, sf, None)
    _seed_confirm_feedback(sf, engine)                     # would nudge weights if not frozen
    loop.set_enabled(False)
    before = dict(engine.scorer.weight_drift)
    res = loop.run_cycle()
    assert res.get("skipped") == "frozen"
    assert engine.scorer.weight_drift == before            # detection keeps running, config unchanged


# ---------- full A → feedback → cycle → B beat (offline) ----------
async def test_ab_flow_evolves_config(wired, shared_chroma):
    orch, engine, _agents, sf = wired
    await orch.replay_scenario("silent_vault")

    from db.models import AlertFeedback, Attribution, AttributionFeedback, AnomalyEvent
    with sf() as s:
        hr_alerts = [r.event_id for r in s.query(AnomalyEvent)
                     .filter(AnomalyEvent.identity_id.like("u_hr%")).limit(2).all()]
        for eid in hr_alerts:                              # analyst marks HR alerts as false positives
            s.add(AlertFeedback(event_id=eid, verdict="FP", operator_id="t"))
        attr = s.query(Attribution).first()
        if attr:
            s.add(AttributionFeedback(attribution_id=attr.id, verdict="CONFIRM", operator_id="t"))
        s.commit()

    loop = EvolveLoop(engine, sf, shared_chroma)
    res = loop.run_cycle()
    assert res["config_version"] >= 1
    assert res["cycle_count"] == 1
    assert len(res["changes"]) >= 1                        # threshold and/or weight actually moved

    reset_keeping_config(sf)                               # keep evolved config, wipe run state
    with sf() as s:
        assert s.query(AnomalyEvent).count() == 0          # run state cleared
    reportB = await orch.replay_scenario("silent_vault_b")
    assert reportB.summary["stages_detected"] >= 1         # B still detects on evolved config


# ---------- helpers ----------
def _seed_confirm_feedback(sf, engine):
    from db.models import Attribution, AttributionFeedback, IdentityRiskHistory
    import json
    with sf() as s:
        s.add(Attribution(id="a1_attr", event_id="a1", identity_id="u_priya_hr",
                          ttp_cluster=json.dumps([{"id": "T1078", "name": "Valid Accounts"}]),
                          kill_chain_stage="Initial Access", ts="2026-01-12T02:00:00Z"))
        s.add(IdentityRiskHistory(identity_id="u_priya_hr", risk_score=0.7, risk_level="HIGH",
                                  risk_dimensions=json.dumps({d: 0.5 for d in RISK_DIMENSIONS}),
                                  active_weights=json.dumps({d: 0.2 for d in RISK_DIMENSIONS})))
        s.add(AttributionFeedback(attribution_id="a1_attr", verdict="CONFIRM", operator_id="t"))
        s.commit()
