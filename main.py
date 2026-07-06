"""FastAPI app factory. Boots with zero routers in P0; routers added in P7 (docs/API.md)."""
from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import settings
from db.session import init_db

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("nexus")


def create_app() -> FastAPI:
    app = FastAPI(title="NEXUS", version="0.1.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],  # localhost demo only
        allow_methods=["*"],
        allow_headers=["*"],
    )
    init_db()

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "demo_mode": settings.demo_mode}

    # Routers registered in P7.
    log.info("NEXUS app created (demo_mode=%s)", settings.demo_mode)
    return app


app = create_app()
