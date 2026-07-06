"""P2 HIDRA-core tests (docs/TESTING.md §3-P2)."""
import numpy as np
import pytest

from core.features import extract_window_features, FEATURE_COLUMNS, N_FEATURES
from core.identity_graph import IdentityGraph
from core.risk_scorer import CARWRiskScorer, RiskScore
from core.topology import build_demo_graph


def _sample_events():
    return [
        {"ts": "2026-01-05T09:00:00Z", "identity_id": "u", "device_id": "d1", "event_type": "auth",
         "src_ip": "10.0.0.1", "dst_asset": "A", "bytes_in": 1_000_000, "bytes_out": 500_000,
         "process": "p", "command": "ls", "success": True},
        {"ts": "2026-01-05T09:05:00Z", "identity_id": "u", "device_id": "d1", "event_type": "access",
         "src_ip": "10.0.0.1", "dst_asset": "B", "bytes_in": 2_000_000, "bytes_out": 800_000,
         "process": "p", "command": "whoami /priv", "success": False},
    ]


def test_feature_vector_shape_and_order():
    v = extract_window_features(_sample_events())
    assert v.shape == (1, N_FEATURES) == (1, 14)
    assert len(FEATURE_COLUMNS) == 14
    # failed_auth_count column reflects the one failed event
    assert v[0, FEATURE_COLUMNS.index("failed_auth_count")] == 1
    assert v[0, FEATURE_COLUMNS.index("privilege_esc_count")] == 1


def test_blast_radius_toy_graph_hand_computed():
    g = IdentityGraph()
    for n in ["u", "d", "a1", "a2", "far"]:
        g.add_identity("asset" if n.startswith("a") or n == "far" else
                       ("device" if n == "d" else "user"), n,
                       {"criticality": 3} if n.startswith("a") or n == "far" else {})
    # u -> d (1) -> a1 (2) -> far (3, beyond depth 2); u -> a2 (1)
    g.add_relationship("u", "d", "OWNS", {})
    g.add_relationship("d", "a1", "CAN_REACH", {})
    g.add_relationship("a1", "far", "CAN_REACH", {})
    g.add_relationship("u", "a2", "ACCESSED", {})
    # reachable within depth 2 from u: d, a2, a1  → 3
    assert g.compute_blast_radius("u") == 3


def test_risk_monotonicity_in_anomaly():
    g = build_demo_graph()
    scorer = CARWRiskScorer()
    lows = scorer.compute_risk_score("u_priya_hr", 0.1, g).composite_score
    highs = scorer.compute_risk_score("u_priya_hr", 0.9, g).composite_score
    assert highs >= lows


def test_weight_profile_switch_renormalises():
    scorer = CARWRiskScorer()
    normal = scorer.active_weights()
    assert abs(sum(normal.values()) - 1.0) < 1e-9
    scorer.update_threat_environment(["T1078"])
    assert scorer.profile == "CAMPAIGN_ACTIVE"
    campaign = scorer.active_weights()
    assert abs(sum(campaign.values()) - 1.0) < 1e-9
    assert campaign != normal


def test_riskscore_pydantic_roundtrip():
    g = build_demo_graph()
    rs = CARWRiskScorer().compute_risk_score("u_admin_01", 0.5, g)
    assert isinstance(rs, RiskScore)
    again = RiskScore.model_validate_json(rs.model_dump_json())
    assert again.identity_id == "u_admin_01"
    assert again.risk_level in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def test_detector_scores_and_persists(tmp_path):
    from core.baseline import HybridDetector
    from data.synthetic import SyntheticLogGenerator
    det = HybridDetector()
    events = SyntheticLogGenerator().generate_baseline_logs("u_priya_hr", days=7)
    det.build_baseline("u_priya_hr", events)
    s = det.score_event("u_priya_hr", events[0])
    assert 0.0 <= s <= 1.0
    p = tmp_path / "det.joblib"
    det.save(str(p))
    det2 = HybridDetector.load(str(p))
    assert abs(det2.score_event("u_priya_hr", events[0]) - s) < 1e-9
