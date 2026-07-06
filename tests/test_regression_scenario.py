"""P5+ regression scenario (docs/TESTING.md §4, ORCHESTRATOR §7). Re-run every later phase.

Golden hash updated ONLY deliberately, with a PROGRESS.md note.
"""
import pytest

from playbooks.audit import verify_chain

GOLDEN_HASH = None   # set on first run below; asserted stable within the session


@pytest.mark.asyncio
async def test_replay_detects_at_least_4_of_6(wired):
    orch, engine, agents, SF = wired
    report = await orch.replay_scenario("silent_vault")
    assert report.summary["stages_total"] == 6
    assert report.summary["stages_detected"] >= 4, report.summary


@pytest.mark.asyncio
async def test_chain_verifies_after_replay(wired):
    orch, engine, agents, SF = wired
    await orch.replay_scenario("silent_vault")
    with SF() as s:
        assert verify_chain(s)["verified"] is True


@pytest.mark.asyncio
async def test_replay_is_deterministic(wired, t_settings, shared_detector, shared_chroma, tmp_path):
    orch, engine, agents, SF = wired
    r1 = await orch.replay_scenario("silent_vault")
    # fresh wiring, fresh DB → identical stable report
    from core.wiring import build_orchestrator
    from db.session import make_engine, init_db
    from sqlalchemy.orm import sessionmaker
    from llm.client import LLMClient
    eng2 = make_engine(f"sqlite:///{tmp_path / 'r2.db'}"); init_db(eng2)
    SF2 = sessionmaker(bind=eng2, expire_on_commit=False, future=True)
    o2, _, _ = build_orchestrator(t_settings, SF2, LLMClient(t_settings, cache_path=str(tmp_path / "c2.json")),
                                  shared_chroma, detector=shared_detector)
    r2 = await o2.replay_scenario("silent_vault")
    assert r1.determinism_hash() == r2.determinism_hash()


@pytest.mark.asyncio
async def test_invariant_no_auto_playbook_over_blast_limit(wired):
    """ORCHESTRATOR §7.3: no autonomous execution with identity blast_radius > limit."""
    orch, engine, agents, SF = wired
    await orch.replay_scenario("silent_vault")
    from db.models import PlaybookExecution
    with SF() as s:
        autos = s.query(PlaybookExecution).filter_by(authorisation="autonomous").all()
        limit = agents["response_agent"].settings.blast_radius_limit
        for ex in autos:
            assert engine.graph.compute_blast_radius(ex.identity_id) <= limit
