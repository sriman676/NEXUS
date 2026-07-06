"""Dependency wiring (docs/ORCHESTRATOR.md §6). No module-level singletons — everything injected."""
from __future__ import annotations

import logging
import os

from core import HIDRAEngine
from core.baseline import HybridDetector
from core.identity_graph import IdentityGraph
from core.risk_scorer import CARWRiskScorer
from core.topology import build_demo_graph
from data.synthetic import SYNTHETIC_IDENTITIES, SyntheticLogGenerator

log = logging.getLogger("nexus.wiring")

BASELINE_PATH = "models/baselines.joblib"


def _train_detector(settings, epd: int) -> HybridDetector:
    """Pure trainer — cache-unaware (ecc:content-hash-cache-pattern)."""
    det = HybridDetector()
    gen = SyntheticLogGenerator(seed=settings.seed)
    for ident in SYNTHETIC_IDENTITIES:
        events = gen.generate_baseline_logs(ident["identity_id"], days=settings.baseline_days,
                                            events_per_day=epd)
        det.build_baseline(ident["identity_id"], events)
    return det


def build_detector(settings, events_per_day: int | None = None, persist: bool = True,
                   use_cache: bool = True) -> HybridDetector:
    """Content-hash cached: identical training config → warm cache hit (fast). Records the run."""
    from core.cache import CACHE_VERSION, cached_artifact, content_hash
    from evolve.perf import record_run
    epd = events_per_day if events_per_day is not None else settings.events_per_day
    key = content_hash({"kind": "baselines", "v": CACHE_VERSION, "seed": settings.seed,
                        "days": settings.baseline_days, "epd": epd,
                        "ids": [i["identity_id"] for i in SYNTHETIC_IDENTITIES]})
    det, hit, dt = cached_artifact(key, lambda: _train_detector(settings, epd), enabled=use_cache)
    record_run("build_detector", dt, hit)
    if persist:
        det.save(BASELINE_PATH)
    return det


def load_or_train_detector(settings) -> HybridDetector:
    if os.path.exists(BASELINE_PATH):
        try:
            return HybridDetector.load(BASELINE_PATH)
        except Exception as e:  # noqa: BLE001
            log.warning("baseline load failed (%s); retraining", e)
    return build_detector(settings)


def build_graph(settings, session_factory=None) -> IdentityGraph:
    graph = None
    if session_factory is not None:
        try:
            with session_factory() as s:
                g = IdentityGraph()
                g.load_snapshot(s, "latest")
                if g.g.number_of_nodes() > 0:
                    graph = g
        except Exception:  # noqa: BLE001
            graph = None
    if graph is None:
        graph = build_demo_graph(seed=settings.seed)
        if session_factory is not None:
            try:
                with session_factory() as s:
                    graph.save_snapshot(s)
            except Exception:  # noqa: BLE001
                pass
    return graph


def build_hidra(settings, session_factory=None, detector: HybridDetector | None = None) -> HIDRAEngine:
    from evolve.engine import LiveConfig
    graph = build_graph(settings, session_factory)
    det = detector or load_or_train_detector(settings)
    engine = HIDRAEngine(graph, det, CARWRiskScorer())
    engine.live_config = LiveConfig(settings, engine.scorer)
    return engine


def build_orchestrator(settings, session_factory, llm_client, chroma_client,
                       detector: HybridDetector | None = None):
    """Build agents 1-3 + Orchestrator. Vuln/Twin (4-5) attach in P6 via attach_p6_agents()."""
    from agents.anomaly_agent import AnomalyAgent
    from agents.attribution_agent import AttributionAgent
    from agents.response_agent import ResponseAgent
    from core.orchestrator import Orchestrator

    engine = build_hidra(settings, session_factory, detector)
    agents = {
        "anomaly_agent": AnomalyAgent(engine, session_factory, settings),
        "attribution_agent": AttributionAgent(engine, llm_client, chroma_client, session_factory, settings),
        "response_agent": ResponseAgent(engine, llm_client, session_factory, settings),
    }
    attach_p6_agents(agents, engine, llm_client, session_factory, settings)
    return Orchestrator(engine, agents, session_factory), engine, agents


def attach_p6_agents(agents, engine, llm_client, session_factory, settings):
    """Vuln + Twin (agents 4-5): on-demand/scheduled, not in the per-event pipeline."""
    from agents.twin_agent import TwinAgent
    from agents.vuln_agent import VulnAgent
    agents["vuln_agent"] = VulnAgent(engine, llm_client, session_factory, settings)
    agents["twin_agent"] = TwinAgent(engine, llm_client, session_factory, settings)
    return agents
