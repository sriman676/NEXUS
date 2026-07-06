"""Context-Adaptive Risk Weighting (CARW) scorer (docs/HIDRA_ENGINE.md §4).

Composite identity risk from 5 weighted dimensions; weight profile shifts when the
Attribution Agent confirms an active campaign. No physics terminology anywhere.
"""
from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel

RISK_DIMENSIONS = {
    "behavioural_anomaly": 0.30,
    "privilege_level": 0.20,
    "lateral_reach": 0.20,
    "threat_environment": 0.15,
    "vulnerability_exposure": 0.15,
}

# Raw weight profiles (renormalised to sum 1.0 at use). CAMPAIGN_ACTIVE tilts toward
# privilege/lateral/threat — the dimensions a live campaign makes more predictive.
WEIGHT_PROFILES = {
    "NORMAL": dict(RISK_DIMENSIONS),
    "ELEVATED": {"behavioural_anomaly": 0.30, "privilege_level": 0.24, "lateral_reach": 0.24,
                 "threat_environment": 0.12, "vulnerability_exposure": 0.10},
    "CAMPAIGN_ACTIVE": {"behavioural_anomaly": 0.30, "privilege_level": 0.26, "lateral_reach": 0.24,
                        "threat_environment": 0.14, "vulnerability_exposure": 0.06},
}

RISK_THRESHOLDS = {"LOW": (0.0, 0.40), "MEDIUM": (0.40, 0.65), "HIGH": (0.65, 0.80), "CRITICAL": (0.80, 1.0)}
_ACTION = {"LOW": "monitor", "MEDIUM": "alert", "HIGH": "contain", "CRITICAL": "isolate"}
_BLAST_CAP = 20


class RiskScore(BaseModel):
    identity_id: str
    composite_score: float
    risk_level: str
    dimension_breakdown: dict
    active_weights: dict
    confidence: float
    computed_at: datetime
    blast_radius: int
    recommended_action: str


def _renormalise(weights: dict) -> dict:
    total = sum(weights.values())
    return {k: v / total for k, v in weights.items()} if total else dict(weights)


def level_for(score: float) -> str:
    for level, (lo, hi) in RISK_THRESHOLDS.items():
        if lo <= score < hi:
            return level
    return "CRITICAL" if score >= 1.0 else "LOW"


class CARWRiskScorer:
    def __init__(self) -> None:
        self.profile = "NORMAL"
        self.active_campaign_ttps: list[str] = []
        self.weight_drift: dict = {}   # EVOLVE E2 writes signed per-dim drift here (bounded ±cap)

    def update_threat_environment(self, active_campaign_ttps: list[str]) -> None:
        self.active_campaign_ttps = list(active_campaign_ttps)
        self.profile = "CAMPAIGN_ACTIVE" if active_campaign_ttps else "NORMAL"

    def set_profile(self, profile: str) -> None:
        if profile not in WEIGHT_PROFILES:
            raise ValueError(f"unknown profile {profile}")
        self.profile = profile

    def active_weights(self) -> dict:
        # apply EVOLVE E2 drift on top of the profile, clamp ≥0, then renormalise to 1.0
        raw = {d: max(0.0, w + self.weight_drift.get(d, 0.0))
               for d, w in WEIGHT_PROFILES[self.profile].items()}
        return _renormalise(raw)

    def compute_risk_score(self, identity_id: str, anomaly_score: float, identity_graph,
                           threat_context: float = 0.0, vuln_exposure: float = 0.0) -> RiskScore:
        scope = identity_graph.get_access_scope(identity_id)
        blast = identity_graph.compute_blast_radius(identity_id)
        max_crit = identity_graph.max_reachable_criticality(identity_id)  # NEXUS-BUILD §4.4 criticality term
        # lateral reach toward crown jewels: half blast-size, half max reachable asset criticality
        lateral = 0.5 * min(1.0, blast / _BLAST_CAP) + 0.5 * min(1.0, max_crit / 5.0)
        dims = {
            "behavioural_anomaly": float(min(1.0, max(0.0, anomaly_score))),
            "privilege_level": min(1.0, scope["privilege_level"] / 4.0),
            "lateral_reach": float(min(1.0, lateral)),
            "threat_environment": float(min(1.0, max(0.0, threat_context))),
            "vulnerability_exposure": float(min(1.0, max(0.0, vuln_exposure))),
        }
        weights = self.active_weights()
        composite = sum(dims[d] * weights[d] for d in RISK_DIMENSIONS)
        composite = float(min(1.0, max(0.0, composite)))
        level = level_for(composite)
        # confidence: higher when the dominant signal (anomaly) is decisive
        confidence = round(0.5 + 0.5 * abs(dims["behavioural_anomaly"] - 0.5) * 2, 3)
        return RiskScore(
            identity_id=identity_id,
            composite_score=round(composite, 4),
            risk_level=level,
            dimension_breakdown={k: round(v, 4) for k, v in dims.items()},
            active_weights={k: round(v, 4) for k, v in weights.items()},
            confidence=confidence,
            computed_at=datetime.now(timezone.utc),
            blast_radius=blast,
            recommended_action=_ACTION[level],
        )
