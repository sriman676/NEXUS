"""Shared pytest fixtures (docs/TESTING.md §2). Fakes fill in as phases land."""
from __future__ import annotations

import pytest

from db.session import Base, make_engine, init_db
from sqlalchemy.orm import sessionmaker


@pytest.fixture
def engine(tmp_path):
    """Fresh file-backed SQLite per test, schema initialised."""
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


# seeded_graph / fake_llm / app / clean_run fixtures are added in P2/P4/P7.
