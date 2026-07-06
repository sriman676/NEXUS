"""One-command demo seed (docs/DATA.md §5): DB → RAG → data → graph → baselines → config v1.

Idempotent; --reset drops and recreates. All seeded (seed=42) → identical state each run.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import settings
from core.risk_scorer import RISK_DIMENSIONS
from core.wiring import build_detector, build_graph
from data.synthetic import SyntheticLogGenerator

log = logging.getLogger("nexus.setup")


def seed_config_v1(session_factory) -> None:
    from db.models import ConfigVersion
    with session_factory() as s:
        if s.query(ConfigVersion).first():
            return
        cfg = {"weights": RISK_DIMENSIONS,
               "thresholds": {"anomaly": settings.anomaly_threshold},
               "efficacy": {}}
        s.add(ConfigVersion(config_json=json.dumps(cfg), created_by="seed"))
        s.commit()


def main(reset: bool = False) -> dict:
    logging.basicConfig(level=logging.INFO)
    from db.session import Base, engine, SessionLocal, init_db

    if reset:
        Base.metadata.drop_all(engine)
        log.info("dropped all tables (--reset)")
    init_db()

    # RAG ingest (network at first run; cached after)
    from rag.setup_rag import setup_rag
    rag_counts = setup_rag(settings.chroma_persist_dir)

    # data corpus + attack day
    gen = SyntheticLogGenerator(seed=settings.seed)
    state = gen.build_demo_state(events_per_day=settings.events_per_day)

    # identity graph snapshot
    graph = build_graph(settings, SessionLocal)

    # baselines
    build_detector(settings)

    # config v1
    seed_config_v1(SessionLocal)

    counts = {
        "rag": rag_counts,
        "clean_events": len(state["clean_days"]),
        "attack_events": len(state["attack_day"]),
        "graph_nodes": graph.g.number_of_nodes(),
        "graph_edges": graph.g.number_of_edges(),
    }
    log.info("setup_demo complete: %s", counts)
    print(json.dumps(counts, indent=2))
    return counts


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--reset", action="store_true")
    main(reset=ap.parse_args().reset)
