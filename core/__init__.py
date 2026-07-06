"""HIDRA integration contract (docs/HIDRA_ENGINE.md §5). Single entry point for all agents/API."""
from __future__ import annotations

from core.baseline import HybridDetector
from core.identity_graph import IdentityGraph
from core.risk_scorer import CARWRiskScorer, RiskScore


class HIDRAEngine:
    def __init__(self, graph: IdentityGraph, detector: HybridDetector,
                 scorer: CARWRiskScorer | None = None):
        self.graph = graph
        self.detector = detector
        self.scorer = scorer or CARWRiskScorer()
        self.live_config = None   # EVOLVE LiveConfig, bound in wiring.build_hidra
        self._last_risk: dict[str, RiskScore] = {}
        self._vuln_exposure: dict[str, float] = {}

    def set_vuln_exposure(self, identity_id: str, exposure: float) -> None:
        self._vuln_exposure[identity_id] = exposure

    def process_event(self, event: dict) -> RiskScore:
        identity_id = event.get("identity_id", "unknown")
        anomaly = self.detector.score_event(identity_id, event)
        threat_ctx = 1.0 if self.scorer.profile == "CAMPAIGN_ACTIVE" else 0.0
        risk = self.scorer.compute_risk_score(
            identity_id, anomaly, self.graph,
            threat_context=threat_ctx,
            vuln_exposure=self._vuln_exposure.get(identity_id, 0.0),
        )
        self._last_risk[identity_id] = risk
        return risk

    def get_identity_risk(self, identity_id: str) -> RiskScore:
        if identity_id in self._last_risk:
            return self._last_risk[identity_id]
        return self.scorer.compute_risk_score(identity_id, 0.0, self.graph)

    def get_high_risk_identities(self, threshold: float = 0.65) -> list[RiskScore]:
        return sorted(
            [r for r in self._last_risk.values() if r.composite_score >= threshold],
            key=lambda r: r.composite_score, reverse=True,
        )
