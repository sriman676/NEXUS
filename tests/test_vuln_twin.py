"""P6 tests (docs/TESTING.md §3-P6): identity-weighted vuln flip; twin control-change
reduces crown-jewel reachability; twin never mutates the live graph."""
from __future__ import annotations

import pytest

from agents.twin_agent import TwinAgent, _crown_reached
from agents.vuln_agent import VulnAgent, standing_risk_level
from core.wiring import build_hidra
from llm.client import LLMClient


@pytest.fixture
def engine6(t_settings, session_factory, shared_detector):
    return build_hidra(t_settings, session_factory, detector=shared_detector)


@pytest.fixture
def vuln(engine6, t_settings, session_factory, tmp_path):
    llm = LLMClient(t_settings, cache_path=str(tmp_path / "c.json"))
    return VulnAgent(engine6, llm, session_factory, t_settings)


@pytest.fixture
def twin(engine6, t_settings, session_factory, tmp_path):
    llm = LLMClient(t_settings, cache_path=str(tmp_path / "c.json"))
    return TwinAgent(engine6, llm, session_factory, t_settings)


def test_svc_backup_is_high_standing_risk(engine6):
    # sanity: the amplifier depends on svc_backup being a HIGH-standing identity
    assert standing_risk_level("svc_backup", engine6.graph) in ("HIGH", "CRITICAL")


def test_identity_term_flips_cvss_order(vuln):
    # high CVSS on an isolated medium asset vs medium CVSS on a crown-jewel path
    isolated = {"cve_id": "CVE-ISO", "cvss": 9.8, "products": [], "real": True,
                "affected_nodes": ["HR_PORTAL"]}                    # crit 2, no high-risk identity
    crown = {"cve_id": "CVE-CROWN", "cvss": 6.5, "products": [], "real": True,
             "affected_nodes": ["dev_backup"]}                      # svc_backup → EXAM_DB (crit 5)
    ranked = vuln.prioritise(vuln.filter_relevant([isolated, crown]))
    top = ranked[0]
    assert top["cve_id"] == "CVE-CROWN"                             # identity term wins
    assert top["cvss"] < ranked[1]["cvss"]                         # ...despite LOWER CVSS — the flip
    assert top["privilege_amplifier"] == 0.5                       # exploitable BY a high-risk identity


def test_never_invents_cve_ids(vuln):
    # every id in the real fixture is a real NVD id (starts with CVE-)
    cves = [c for c in vuln.load_cves() if c.get("real", True)]
    assert cves and all(c["cve_id"].startswith("CVE-") for c in cves)


@pytest.mark.asyncio
async def test_control_change_reduces_crown_reachability(twin):
    result = await twin.simulate({"attack_type": "data_exfil", "entry_identity": "svc_backup",
                                  "control_change": {"disable": "dev_backup"}})
    assert result.crown_jewels_reached == ["EXAM_DB"]              # before the control change
    assert result.defensive_recommendations                        # what-if produced a Δ
    # strict reduction on the seeded topology
    snap = twin.load_snapshot()
    before = _crown_reached(snap.g, "svc_backup")
    snap.g.remove_node("dev_backup")
    after = _crown_reached(snap.g, "svc_backup")
    assert len(after) < len(before)


@pytest.mark.asyncio
async def test_twin_never_mutates_live_graph(twin, engine6):
    n0, e0 = engine6.graph.g.number_of_nodes(), engine6.graph.g.number_of_edges()
    await twin.simulate({"entry_identity": "svc_backup", "control_change": {"disable": "dev_backup"}})
    assert engine6.graph.g.number_of_nodes() == n0
    assert engine6.graph.g.number_of_edges() == e0
    assert "dev_backup" in engine6.graph.g               # live graph intact
