"""P5 playbook + gate tests (docs/TESTING.md §3-P5)."""
import pytest

from agents.response_agent import ResponseAgent
from playbooks import PLAYBOOK_REGISTRY, get_playbook
from playbooks.audit import verify_chain


def test_registry_has_five_playbooks():
    assert set(PLAYBOOK_REGISTRY) == {
        "revoke_credential", "isolate_endpoint", "block_ip", "snapshot_state", "escalate_human"}


def test_unknown_playbook_raises(session):
    with pytest.raises(ValueError):
        get_playbook("nope", session, None)


def test_playbook_executes_and_chains(session):
    pb = get_playbook("revoke_credential", session, None)
    res = pb.execute("u_priya_hr", {"event_ts": "2026-01-12T02:00:00Z"})
    assert res["outcome"] == "success" and res["blast_radius"] == 1
    assert verify_chain(session)["verified"] is True


def test_block_ip_skips_internal_ranges(session):
    pb = get_playbook("block_ip", session, None)
    res = pb.execute("u1", {"src_ips": ["10.0.0.5", "203.0.113.9"], "event_ts": "t"})
    assert res["reversal_state"]["blocked"] == ["203.0.113.9"]
    assert res["reversal_state"]["skipped"] == ["10.0.0.5"]


# ---- gate table: auto iff risk>0.75 AND pb.blast<=2 AND identity_blast<=5 ----
@pytest.mark.parametrize("risk_level,composite,new_dev,exfil,expected_pb", [
    ("CRITICAL", 0.85, False, 0.0, "isolate_endpoint"),
    ("HIGH", 0.70, True, 0.0, "revoke_credential"),
    ("HIGH", 0.70, False, 3.0, "block_ip"),
    ("HIGH", 0.70, False, 0.0, "revoke_credential"),
    ("MEDIUM", 0.50, False, 0.0, "monitor_enhanced"),
])
def test_selection_table(t_settings, risk_level, composite, new_dev, exfil, expected_pb):
    agent = ResponseAgent(engine=None, llm_client=None, session_factory=None, settings=t_settings)
    pb, _ = agent._select(risk_level, {"new_device_flag": new_dev, "exfil_ratio": exfil}, identity_blast=3)
    assert pb == expected_pb


@pytest.mark.parametrize("composite,pb_blast,ident_blast,should_auto", [
    (0.80, 2, 3, True),      # all conditions met
    (0.74, 2, 3, False),     # risk below 0.75
    (0.80, 3, 3, False),     # pb blast > 2
    (0.80, 2, 9, False),     # identity blast > limit
])
def test_gate_auto_conditions(t_settings, composite, pb_blast, ident_blast, should_auto):
    auto = (composite > t_settings.risk_high_threshold
            and pb_blast <= t_settings.auto_playbook_blast_max
            and ident_blast <= t_settings.blast_radius_limit)
    assert auto is should_auto
