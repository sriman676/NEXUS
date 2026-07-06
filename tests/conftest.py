"""Shared pytest fixtures (docs/TESTING.md §2). No network; deterministic."""
from __future__ import annotations

import json

import pytest
from sqlalchemy.orm import sessionmaker

from config import Settings
from db.session import make_engine, init_db


@pytest.fixture
def engine(tmp_path):
    url = f"sqlite:///{tmp_path / 'test.db'}"
    eng = make_engine(url)
    init_db(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session(engine):
    Session = sessionmaker(bind=engine, expire_on_commit=False, future=True)
    s = Session()
    yield s
    s.close()


@pytest.fixture
def session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


@pytest.fixture
def t_settings():
    return Settings(demo_mode="offline", events_per_day=60)


# ---- heavier shared fixtures (session-scoped: built once) ----
@pytest.fixture(scope="session")
def shared_detector():
    from core.wiring import build_detector
    return build_detector(Settings(events_per_day=60), events_per_day=60, persist=False)


@pytest.fixture(scope="session")
def shared_chroma(tmp_path_factory):
    """Persistent Chroma built from the committed 40-technique subset (network-free)."""
    from rag.ingest import SUBSET_PATH, build_technique_document
    from rag.retrieve import ChromaClient
    d = tmp_path_factory.mktemp("chroma")
    client = ChromaClient(persist_dir=str(d))
    with open(SUBSET_PATH, encoding="utf-8") as f:
        techs = json.load(f)
    docs, metas, ids = [], [], []
    for t in techs:
        doc, meta = build_technique_document(t)
        docs.append(doc); metas.append(meta); ids.append(t["id"])
    client.upsert("attck_techniques", docs, metas, ids)
    return client


@pytest.fixture
def wired(t_settings, session_factory, shared_detector, shared_chroma, tmp_path):
    """Orchestrator + engine + agents wired with offline LLM and subset-Chroma."""
    from core.wiring import build_orchestrator
    from llm.client import LLMClient
    llm = LLMClient(t_settings, cache_path=str(tmp_path / "llm_cache.json"))
    orch, engine, agents = build_orchestrator(t_settings, session_factory, llm, shared_chroma,
                                              detector=shared_detector)
    return orch, engine, agents, session_factory
