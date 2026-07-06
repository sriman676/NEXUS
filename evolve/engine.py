"""EVOLVE mechanisms E1–E5 (docs/EVOLVE.md §2). Bounded, deterministic, no LLM in the loop.

LiveConfig is the single mutable-config surface the loop adapts; it is bound to the running
CARWRiskScorer so weight nudges take effect immediately (data-driven UI, no code change).
The blast-radius safety gate is deliberately NOT represented here — it never adapts (§8).
"""
from __future__ import annotations

from core.risk_scorer import RISK_DIMENSIONS
from data.synthetic import SYNTHETIC_IDENTITIES
from evolve.models import ConfigSnapshot

# identity -> cohort key (dept:role), matching core.baseline._cohort_key
COHORT_OF = {i["identity_id"]: f'{i["dept"]}:{i["role"]}' for i in SYNTHETIC_IDENTITIES}


def cohort_of(identity_id: str) -> str:
    return COHORT_OF.get(identity_id, "default")


class LiveConfig:
    """Runtime detection config. Persisted/rolled back via ConfigSnapshot + config_versions table."""

    def __init__(self, settings, scorer):
        self.settings = settings
        self.scorer = scorer
        self.base_threshold = float(settings.anomaly_threshold)
        self.thresholds: dict[str, float] = {}
        self.efficacy: dict[str, dict] = {}
        self.version = 0
        self.cycle_count = 0
        self.enabled = bool(settings.evolve_enabled)
        # scorer applies drift in active_weights(); LiveConfig is the sole writer.
        scorer.weight_drift = {d: 0.0 for d in RISK_DIMENSIONS}

    # ---- reads (detection path + UI) ----
    def threshold_for(self, identity_id: str) -> float:
        return self.thresholds.get(cohort_of(identity_id), self.base_threshold)

    def efficacy_score(self, playbook: str) -> float:
        """Laplace-smoothed success rate (E4). Uniform 0.5 when unseen → order-neutral."""
        e = self.efficacy.get(playbook, {"successes": 0, "executions": 0})
        return (e["successes"] + 1) / (e["executions"] + 2)

    def rank_playbooks(self, candidates: list[str]) -> list[str]:
        """E4: order recommendations by efficacy (ties broken by name for determinism)."""
        return sorted(candidates, key=lambda p: (-self.efficacy_score(p), p))

    # ---- E1: per-cohort threshold tuner ----
    def tune_threshold(self, cohort: str, fp_rate: float, fn_flag: bool) -> tuple[float, float]:
        cur = self.thresholds.get(cohort, self.base_threshold)
        step = self.settings.evolve_threshold_step
        new = cur
        if fp_rate > 0.30:
            new += step               # too many false positives → desensitise
        if fn_flag:
            new -= step               # missed a true attack → sensitise
        new = min(self.settings.evolve_threshold_max,
                  max(self.settings.evolve_threshold_min, round(new, 4)))
        self.thresholds[cohort] = new
        return cur, new

    # ---- E2: CARW weight nudger ----
    def nudge_weights(self, dims: list[str], direction: int) -> None:
        """+1 on confirmed attribution, -1 on rejected. Drift capped ±cap/dim; renorm at use."""
        step = self.settings.evolve_weight_step * direction
        cap = self.settings.evolve_weight_drift_cap
        for d in dims:
            if d in self.scorer.weight_drift:
                nd = self.scorer.weight_drift[d] + step
                self.scorer.weight_drift[d] = round(min(cap, max(-cap, nd)), 4)

    def reset_weights(self) -> None:
        self.scorer.weight_drift = {d: 0.0 for d in RISK_DIMENSIONS}

    # ---- E4: playbook efficacy ----
    def record_outcome(self, playbook: str, success: bool) -> None:
        e = self.efficacy.setdefault(playbook, {"successes": 0, "executions": 0})
        e["executions"] += 1
        if success:
            e["successes"] += 1

    # ---- snapshot / restore (E: reversibility invariant) ----
    def snapshot(self) -> ConfigSnapshot:
        return ConfigSnapshot(version=self.version, thresholds=dict(self.thresholds),
                              weight_drift=dict(self.scorer.weight_drift),
                              efficacy={k: dict(v) for k, v in self.efficacy.items()})

    def restore(self, snap: ConfigSnapshot | dict) -> None:
        if isinstance(snap, dict):
            snap = ConfigSnapshot(**snap)
        self.thresholds = dict(snap.thresholds)
        self.scorer.weight_drift = {d: snap.weight_drift.get(d, 0.0) for d in RISK_DIMENSIONS}
        self.efficacy = {k: dict(v) for k, v in snap.efficacy.items()}

    def drift_summary(self) -> dict:
        """Everything the dashboard needs to render live, bound-checked config (no hardcoding)."""
        base = self.scorer.active_weights()  # renormalised, drift already applied
        return {
            "base_threshold": self.base_threshold,
            "threshold_bounds": [self.settings.evolve_threshold_min, self.settings.evolve_threshold_max],
            "thresholds": {c: self.thresholds.get(c, self.base_threshold) for c in sorted(set(COHORT_OF.values()))},
            "base_weights": dict(RISK_DIMENSIONS),
            "weight_drift": dict(self.scorer.weight_drift),
            "active_weights": {k: round(v, 4) for k, v in base.items()},
            "weight_cap": self.settings.evolve_weight_drift_cap,
            "efficacy": {k: round(self.efficacy_score(k), 3) for k in self.efficacy},
        }


# ---- E3: baseline refresher with poisoning guard + regression gate ----
def training_set(events: list[dict], feedback: dict[str, str]) -> list[dict]:
    """Retrain corpus = all events MINUS analyst-MALICIOUS windows (poisoning guard, §2 E3).

    feedback maps event_id -> "BENIGN"|"MALICIOUS". Malicious-verdicted events are excluded so a
    confirmed-attack window can never be learned as normal.
    """
    from agents.anomaly_agent import event_id_for
    bad = {eid for eid, v in feedback.items() if v == "MALICIOUS"}
    return [e for e in events if event_id_for(e) not in bad]


def refresh_baselines(new_detector, sanity_events: list[dict], threshold: float) -> tuple[bool, str]:
    """Regression gate: a refreshed model must still flag known attack windows (§2 E3).

    Returns (accepted, reason). Caller archives the old model and swaps only when accepted.
    """
    if not sanity_events:
        return True, "no sanity windows"
    scores = [new_detector.score_event(e.get("identity_id", "unknown"), e) for e in sanity_events]
    if max(scores, default=0.0) < threshold:
        return False, f"regression: max attack anomaly {max(scores, default=0.0):.3f} < {threshold}"
    return True, "attack windows still anomalous"
