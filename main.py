"""FastAPI app factory (docs/API.md §1). Context built once at startup; routers on app.state."""
from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.deps import Context, build_context
from api.routers import alerts, attribution, evolve, identities, response, twin, vulns
from config import settings

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("nexus")

_ROUTERS = (identities, alerts, attribution, response, vulns, twin, evolve)


def create_app(ctx: Context | None = None) -> FastAPI:
    app = FastAPI(title="NEXUS — Cyber Resilience Platform", version="2.0.0")
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
    app.state.ctx = ctx or build_context(settings)

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "demo_mode": settings.demo_mode}

    for mod in _ROUTERS:
        app.include_router(mod.router, prefix="/api", tags=[mod.TAG])
    log.info("NEXUS app created (demo_mode=%s, routers=%d)", settings.demo_mode, len(_ROUTERS))
    return app


app = create_app()
