"""P0 smoke: app imports, config loads, DB initialises."""


def test_config_defaults():
    from config import settings
    assert settings.demo_mode == "offline"
    assert settings.seed == 42


def test_app_imports_and_health():
    from main import app
    routes = {getattr(r, "path", None) for r in app.routes}
    assert "/health" in routes


def test_init_db_idempotent(engine):
    from db.session import init_db
    init_db(engine)  # second call must not raise
