"""P7 API tests (docs/TESTING.md §3-P7): every endpoint 200 + schema-valid on seeded state;
approve executes a playbook and closes the escalation; /api/audit verified=true; evolve endpoints live (P9)."""
from __future__ import annotations

import asyncio

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.orm import sessionmaker

from api.deps import build_context
from config import Settings
from db.session import init_db, make_engine
from llm.client import LLMClient
from main import create_app


@pytest.fixture(scope="module")
def seeded_ctx(tmp_path_factory, shared_chroma):
    """Seed the API's DB ONCE per module (replay is expensive) — every test shares this state."""
    d = tmp_path_factory.mktemp("apidb")
    eng = make_engine(f"sqlite:///{d / 'nexus.db'}")
    init_db(eng)
    sf = sessionmaker(bind=eng, expire_on_commit=False, future=True)
    settings = Settings(demo_mode="offline", events_per_day=60)
    llm = LLMClient(settings, cache_path=str(d / "c.json"))
    ctx = build_context(settings, session_factory=sf, llm=llm, chroma=shared_chroma)
    asyncio.run(ctx.orchestrator.replay_scenario("silent_vault"))  # alerts/attribution/escalation/audit
    asyncio.run(ctx.orchestrator.run_vuln_cycle())                 # vuln queue
    return ctx


@pytest.fixture
async def api(seeded_ctx):
    app = create_app(ctx=seeded_ctx)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
        yield c


async def test_health_and_identities(api):
    assert (await api.get("/health")).status_code == 200
    r = await api.get("/api/identities", params={"threshold": 0.0})
    assert r.status_code == 200 and isinstance(r.json(), list) and r.json()
    r = await api.get("/api/identities/u_admin_01/risk")
    assert r.status_code == 200 and r.json()["identity_id"] == "u_admin_01"
    assert (await api.get("/api/identities/u_admin_01/graph")).json()["nodes"]
    assert (await api.get("/api/identities/nope/risk")).status_code == 404


async def test_event_and_history(api):
    ev = {"identity_id": "u_admin_01", "ts": "2025-01-01T00:00:00Z", "event_type": "auth",
          "src_ip": "10.0.0.5", "success": True, "device_id": "dev_admin01"}
    r = await api.post("/api/identities/event", json=ev)
    assert r.status_code == 200 and "composite_score" in r.json()
    assert (await api.get("/api/identities/u_admin_01/history")).status_code == 200


async def test_alerts_and_replay(api):
    alerts = (await api.get("/api/alerts")).json()
    assert alerts, "replay should have produced anomaly alerts"
    assert (await api.get(f"/api/alerts/{alerts[0]['event_id']}")).status_code == 200
    r = await api.post("/api/simulate/attack")
    assert r.status_code == 200 and "scenario_id" in r.json()
    assert (await api.get("/api/metrics")).status_code == 200


async def test_attribution(api):
    assert (await api.get("/api/attribution/feed")).status_code == 200
    assert "techniques" in (await api.get("/api/attribution/attack-map")).json()
    assert (await api.get("/api/attribution/active-campaigns")).status_code == 200


async def test_approve_closes_escalation_and_audit_verified(api):
    pend = (await api.get("/api/response/pending")).json()
    assert pend, "SILENT VAULT should leave an OPEN escalation"
    item = pend[0]["escalation_id"]
    res = await api.post(f"/api/response/{item}/approve", json={"operator_id": "op1"})
    assert res.status_code == 200 and res.json()["outcome"] == "success"
    still_open = [p["escalation_id"] for p in (await api.get("/api/response/pending")).json()]
    assert item not in still_open                        # escalation closed
    audit = (await api.get("/api/audit")).json()
    assert audit["verified"] is True and audit["length"] > 0
    assert (await api.get("/api/response/metrics")).status_code == 200


async def test_vulns(api):
    q = (await api.get("/api/vulns/queue")).json()
    assert q and q[0]["priority_rank"] == 1
    assert (await api.post("/api/vulns/refresh")).json()["status"] == "scheduled"
    exp = (await api.get("/api/vulns/identity/svc_backup/exposure")).json()
    assert exp["identity_id"] == "svc_backup"


async def test_twin(api):
    r = await api.post("/api/twin/simulate", json={"entry_identity": "svc_backup",
                                                   "control_change": {"disable": "dev_backup"}})
    assert r.status_code == 200
    sid = r.json()["simulation_id"]
    sim = (await api.get(f"/api/twin/simulate/{sid}")).json()
    assert sim["entry_identity"] == "svc_backup" and sim["crown_jewels_reached"] == ["EXAM_DB"]
    assert (await api.get("/api/twin/graph")).json()["nodes"]


async def test_evolve_endpoints(api):
    status = (await api.get("/api/evolve/status")).json()
    assert status["enabled"] is True and "drift_summary" in status
    # feedback on a real alert records; unknown 404; bad verdict 422
    eid = (await api.get("/api/alerts")).json()[0]["event_id"]
    assert (await api.post(f"/api/feedback/alert/{eid}", json={"verdict": "FP"})).status_code == 200
    assert (await api.post("/api/feedback/alert/nope", json={"verdict": "FP"})).status_code == 404
    assert (await api.post(f"/api/feedback/alert/{eid}", json={"verdict": "BAD"})).status_code == 422
    # a cycle runs, bumps version, and stays freezable
    cyc = (await api.post("/api/evolve/cycle")).json()
    assert cyc["config_version"] >= 1
    assert (await api.post("/api/evolve/freeze")).json()["enabled"] is False
    assert (await api.post("/api/evolve/unfreeze")).json()["enabled"] is True
    assert (await api.get("/api/evolve/log")).status_code == 200
