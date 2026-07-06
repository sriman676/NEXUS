"""Hybrid anomaly detector — per-identity IsolationForest, cohort fallback (docs/HIDRA_ENGINE.md §3.3).

Model + score-normalisation bounds are persisted together (TROUBLESHOOTING sklearn note):
IsolationForest.decision_function is unbounded, so we store train-time min/max and map to
[0,1] where 1.0 = most anomalous.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from core.features import extract_features, N_FEATURES

MIN_EVENTS = 50   # below this, fall back to the cohort model


@dataclass
class IdentityBaseline:
    key: str
    model: IsolationForest
    dmin: float
    dmax: float
    feat_mean: np.ndarray = field(default_factory=lambda: np.zeros(1))
    feat_std: np.ndarray = field(default_factory=lambda: np.ones(1))

    def score(self, X: np.ndarray) -> float:
        df = float(self.model.decision_function(X)[0])
        if self.dmax - self.dmin < 1e-9:
            return 0.5
        anomaly = (self.dmax - df) / (self.dmax - self.dmin)
        return float(min(1.0, max(0.0, anomaly)))

    def top_contributors(self, X: np.ndarray, k: int = 3) -> list[tuple[int, float]]:
        """(feature_index, z-score) for the k most deviating features — UI explainability."""
        z = (X[0] - self.feat_mean) / np.where(self.feat_std < 1e-9, 1.0, self.feat_std)
        idx = np.argsort(-np.abs(z))[:k]
        return [(int(i), float(round(z[i], 3))) for i in idx]


def _cohort_key(identity_meta: dict) -> str:
    return f"{identity_meta.get('dept', '?')}:{identity_meta.get('role', '?')}"


class HybridDetector:
    def __init__(self, window_days: int = 30):
        self.window_days = window_days
        self.isolation_forest_params = dict(n_estimators=100, contamination=0.05, random_state=42)
        self.models: dict[str, IdentityBaseline] = {}   # keyed by identity_id or cohort key
        self.identity_cohort: dict[str, str] = {}       # identity_id -> cohort key
        self.known_devices: set[str] = set()

    def extract_features(self, event: dict) -> np.ndarray:
        return extract_features(event, self.known_devices)

    def _fit(self, key: str, feats: np.ndarray) -> IdentityBaseline:
        model = IsolationForest(**self.isolation_forest_params)
        model.fit(feats)
        df = model.decision_function(feats)
        return IdentityBaseline(key=key, model=model, dmin=float(df.min()), dmax=float(df.max()),
                                feat_mean=feats.mean(axis=0), feat_std=feats.std(axis=0))

    def build_baseline(self, identity_id: str, historical_events: list[dict]) -> IdentityBaseline | None:
        for e in historical_events:
            if e.get("device_id"):
                self.known_devices.add(e["device_id"])
        if len(historical_events) < 2:
            return None
        feats = np.vstack([extract_features(e, self.known_devices) for e in historical_events])
        baseline = self._fit(identity_id, feats)
        if len(historical_events) >= MIN_EVENTS:
            self.models[identity_id] = baseline
        return baseline

    def build_cohort_baseline(self, cohort_key: str, identity_ids: list[str],
                              historical_events: list[dict]) -> IdentityBaseline:
        for iid in identity_ids:
            self.identity_cohort[iid] = cohort_key
        for e in historical_events:
            if e.get("device_id"):
                self.known_devices.add(e["device_id"])
        feats = np.vstack([extract_features(e, self.known_devices)
                           for e in historical_events]) if historical_events \
            else np.zeros((1, N_FEATURES))
        baseline = self._fit(cohort_key, feats)
        self.models[cohort_key] = baseline
        return baseline

    def _resolve(self, identity_id: str) -> IdentityBaseline | None:
        if identity_id in self.models:
            return self.models[identity_id]
        cohort = self.identity_cohort.get(identity_id)
        return self.models.get(cohort) if cohort else None

    def score_event(self, identity_id: str, event: dict) -> float:
        baseline = self._resolve(identity_id)
        if baseline is None:
            return 0.5   # cold start, no model → neutral
        return baseline.score(extract_features(event, self.known_devices))

    def contributors(self, identity_id: str, event: dict, k: int = 3) -> list[tuple[int, float]]:
        baseline = self._resolve(identity_id)
        if baseline is None:
            return []
        return baseline.top_contributors(extract_features(event, self.known_devices), k)

    # ---- persistence (model + bounds together) ----
    def save(self, path: str) -> None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        joblib.dump({
            "models": self.models,
            "identity_cohort": self.identity_cohort,
            "known_devices": self.known_devices,
            "params": self.isolation_forest_params,
        }, path)

    @classmethod
    def load(cls, path: str) -> "HybridDetector":
        blob = joblib.load(path)
        det = cls()
        det.models = blob["models"]
        det.identity_cohort = blob["identity_cohort"]
        det.known_devices = blob["known_devices"]
        det.isolation_forest_params = blob["params"]
        return det
