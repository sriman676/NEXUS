"""SQLite session + engine. WAL mode so API and dashboard read concurrently (DB_SCHEMA.md)."""
from __future__ import annotations

import os
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, DeclarativeBase

from config import settings


class Base(DeclarativeBase):
    pass


def _sqlite_path(url: str) -> str | None:
    prefix = "sqlite:///"
    return url[len(prefix):] if url.startswith(prefix) else None


def make_engine(database_url: str | None = None):
    url = database_url or settings.database_url
    path = _sqlite_path(url)
    if path and path != ":memory:":
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    engine = create_engine(url, future=True, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _wal(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    return engine


engine = make_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)


def init_db(target_engine=None) -> None:
    """Idempotent CREATE IF NOT EXISTS for all mapped models."""
    import db.models  # noqa: F401 — register models on Base.metadata
    Base.metadata.create_all(target_engine or engine)
