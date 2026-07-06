"""Tamper-evident hash-chained audit log (docs/PLAYBOOKS.md §audit).

row_hash = sha256(prev_hash + canonical(step_json)). verify_chain() recomputes head→tail.
SQLite can't enforce append-only; the chain IS the tamper evidence.
"""
from __future__ import annotations

import hashlib
import json

from db.models import AuditLog

GENESIS = "0" * 64


def _canonical(step: dict) -> str:
    return json.dumps(step, sort_keys=True, separators=(",", ":"), default=str)


def _row_hash(prev_hash: str, step_json: str) -> str:
    return hashlib.sha256((prev_hash + step_json).encode()).hexdigest()


def append_audit(session, execution_id: str, step: dict) -> AuditLog:
    """Append one immutable step to the chain and commit immediately (no batching)."""
    last = session.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last.row_hash if last else GENESIS
    step_json = _canonical(step)
    row = AuditLog(execution_id=execution_id, step_json=step_json,
                   prev_hash=prev_hash, row_hash=_row_hash(prev_hash, step_json))
    session.add(row)
    session.commit()
    return row


def verify_chain(session) -> dict:
    """Recompute the whole chain. Returns {verified, length}."""
    rows = session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    prev = GENESIS
    for r in rows:
        if r.prev_hash != prev or r.row_hash != _row_hash(prev, r.step_json):
            return {"verified": False, "length": len(rows)}
        prev = r.row_hash
    return {"verified": True, "length": len(rows)}
