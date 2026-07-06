"""App context built ONCE and stored on app.state (docs/API.md §1).

Everything is injected — no module-level singletons. Tests pass their own session_factory,
chroma and llm to build_context() so the API runs against a throwaway DB, fully offline.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from fastapi import Request

log = logging.getLogger("nexus.api.deps")


@dataclass
class Context:
    settings: object
    session_factory: object
    engine: object
    orchestrator: object
    agents: dict
    llm: object
    chroma: object


def build_context(settings, session_factory=None, llm=None, chroma=None) -> Context:
    from core.wiring import build_orchestrator
    from db.session import SessionLocal, init_db
    from llm.client import LLMClient
    from rag.retrieve import ChromaClient

    sf = session_factory or SessionLocal
    if session_factory is None:
        init_db()
    _llm = llm or LLMClient(settings)
    if chroma is None:
        try:
            chroma = ChromaClient(settings.chroma_persist_dir)
        except Exception as e:  # noqa: BLE001 — attribution still works via hint layer
            log.warning("chroma unavailable (%s); attribution degrades to hints only", e)
            chroma = None
    orch, engine, agents = build_orchestrator(settings, sf, _llm, chroma)
    return Context(settings, sf, engine, orch, agents, _llm, chroma)


def get_ctx(request: Request) -> Context:
    return request.app.state.ctx
