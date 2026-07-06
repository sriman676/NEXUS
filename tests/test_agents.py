"""P5 agent tests (docs/TESTING.md §3-P5)."""
import pytest

from agents.attribution_agent import _signal_hints


def test_signal_hints_map_scenario_observables():
    assert "T1110" in _signal_hints({"event_type": "auth", "success": False, "src_ip": "203.0.113.1"})
    assert "T1078" in _signal_hints({"event_type": "auth", "success": True, "src_ip": "203.0.113.1"})
    assert "T1021" in _signal_hints({"process": "psexec.exe", "command": "connect svc_backup"})
    assert "T1005" in _signal_hints({"process": "sqlcmd.exe", "command": "SELECT * FROM exam_results"})
    assert "T1041" in _signal_hints({"process": "curl.exe", "bytes_out": 800_000_000})


@pytest.mark.asyncio
async def test_anomaly_agent_emits_on_malicious(wired):
    orch, engine, agents, SF = wired
    from agents.base import PipelineState
    exfil = {"ts": "2026-01-12T03:04:00Z", "identity_id": "svc_backup", "device_id": "dev_attacker_new",
             "event_type": "access", "src_ip": "203.0.113.66", "dst_asset": "EXAM_DB",
             "bytes_in": 5_000_000, "bytes_out": 800_000_000, "process": "curl.exe",
             "command": "curl -T dump.zip", "success": True}
    state = await orch.process_event(exfil)
    assert state.anomaly_event is not None
    assert state.risk.risk_level in {"HIGH", "CRITICAL", "MEDIUM"}


@pytest.mark.asyncio
async def test_attribution_only_cites_corpus_tids(wired):
    orch, engine, agents, SF = wired
    from agents.base import PipelineState
    ev = {"ts": "2026-01-12T02:20:00Z", "identity_id": "u_priya_hr", "device_id": "dev_attacker_new",
          "event_type": "process", "src_ip": "203.0.113.66", "dst_asset": "AD_DC01",
          "bytes_in": 3_000_000, "bytes_out": 1_000_000, "process": "powershell.exe",
          "command": "whoami /priv", "success": True}
    state = await orch.process_event(ev)
    if state.attribution:   # detected + attributed
        valid = set(agents["attribution_agent"].tid_names)
        for t in state.attribution.ttp_cluster:
            base = t["id"].split(".")[0]
            assert t["id"] in valid or base in valid


@pytest.mark.asyncio
async def test_idempotent_reprocessing(wired):
    orch, engine, agents, SF = wired
    from db.models import AuditLog
    ev = {"ts": "2026-01-12T02:48:00Z", "identity_id": "svc_backup", "device_id": "dev_attacker_new",
          "event_type": "access", "src_ip": "203.0.113.66", "dst_asset": "EXAM_DB",
          "bytes_in": 20_000_000, "bytes_out": 3_000_000, "process": "sqlcmd.exe",
          "command": "SELECT * FROM exam_results", "success": True}
    await orch.process_event(ev)
    with SF() as s:
        n1 = s.query(AuditLog).count()
    await orch.process_event(ev)      # same event → no new audit rows
    with SF() as s:
        n2 = s.query(AuditLog).count()
    assert n2 == n1
