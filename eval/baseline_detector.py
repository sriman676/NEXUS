"""Naive baseline comparator (docs/EVAL.md §3). Static per-feature z-score thresholding on
bytes_out and failed_auth ONLY — no identity context, no graph, no adaptation. In-repo so the
NEXUS-vs-baseline comparison is reproducible on the same data with the same metric definitions.
"""
from __future__ import annotations

import statistics as st

_EPS = 1e-9


class BaselineDetector:
    def __init__(self, z: float = 3.0):
        self.z = z
        self.mean_bo = self.std_bo = 0.0
        self.mean_fa = self.std_fa = 0.0

    @staticmethod
    def _bo(e: dict) -> float:
        return e.get("bytes_out", 0) / 1_000_000.0     # MB out

    @staticmethod
    def _fa(e: dict) -> float:
        return 0.0 if e.get("success", True) else 1.0   # failed auth flag

    def fit(self, events: list[dict]) -> "BaselineDetector":
        bo = [self._bo(e) for e in events] or [0.0]
        fa = [self._fa(e) for e in events] or [0.0]
        self.mean_bo, self.std_bo = st.mean(bo), (st.pstdev(bo) or _EPS)
        self.mean_fa, self.std_fa = st.mean(fa), (st.pstdev(fa) or _EPS)
        return self

    def predict(self, event: dict) -> bool:
        """Positive iff |z| exceeds the threshold on either watched feature."""
        z_bo = abs((self._bo(event) - self.mean_bo) / self.std_bo)
        z_fa = abs((self._fa(event) - self.mean_fa) / self.std_fa)
        return z_bo > self.z or z_fa > self.z


if __name__ == "__main__":   # ponytail: smallest runnable check
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from data import attack_scenarios
    ev = attack_scenarios.load("silent_vault")
    det = BaselineDetector().fit(ev)
    pos = sum(det.predict(e) for e in ev)
    mal = sum(1 for e in ev if e.get("label") == "malicious")
    assert pos >= 1, "baseline should flag the massive exfil window"
    print(f"baseline flagged {pos}/{len(ev)} events; {mal} are ground-truth malicious")
