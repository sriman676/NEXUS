"""P5 audit-chain tests (docs/PLAYBOOKS.md §audit, TESTING §3-P5)."""
from playbooks.audit import append_audit, verify_chain, GENESIS


def test_chain_appends_and_verifies(session):
    for i in range(4):
        append_audit(session, "exec1", {"step": i, "action": "x"})
    res = verify_chain(session)
    assert res["verified"] is True and res["length"] == 4


def test_first_row_links_to_genesis(session):
    row = append_audit(session, "e", {"step": 0})
    assert row.prev_hash == GENESIS


def test_tampering_breaks_verification(session):
    from db.models import AuditLog
    for i in range(3):
        append_audit(session, "e", {"step": i})
    row = session.query(AuditLog).order_by(AuditLog.id.asc()).first()
    row.step_json = '{"step":999}'      # tamper without recomputing hash
    session.commit()
    assert verify_chain(session)["verified"] is False
