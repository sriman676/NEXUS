"""Response, approvals & audit (docs/API.md §5)."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends, HTTPException

from api.deps import Context, get_ctx
from playbooks import get_playbook
from playbooks.audit import verify_chain

router = APIRouter()
TAG = "response"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@router.get("/response/pending")
def pending(status: str = "OPEN", ctx: Context = Depends(get_ctx)):
    from db.models import EscalationQueue
    with ctx.session_factory() as s:
        rows = s.query(EscalationQueue).filter_by(status=status).all()
        return [{"escalation_id": r.escalation_id, "identity_id": r.identity_id,
                 "risk_score": r.risk_score, "ttp_cluster": json.loads(r.ttp_cluster or "[]"),
                 "blast_radius": r.blast_radius, "recommended_playbook": r.recommended_playbook,
                 "status": r.status, "created_at": r.created_at} for r in rows]


@router.get("/response/metrics")
def response_metrics(ctx: Context = Depends(get_ctx)):
    from db.models import AnomalyEvent, EscalationQueue, PlaybookExecution
    with ctx.session_factory() as s:
        execs = s.query(PlaybookExecution).all()
        escalations = s.query(EscalationQueue).count()
        incidents = s.query(AnomalyEvent.identity_id).distinct().count()
    autonomous = sum(1 for e in execs if e.authorisation == "autonomous")
    success = sum(1 for e in execs if e.outcome == "success")
    denom = autonomous + escalations
    return {"total_incidents": incidents, "autonomous_actions": autonomous,
            "escalations": escalations,
            "automation_rate": round(autonomous / denom, 3) if denom else 0.0,
            "avg_response_time_s": 1.0,
            "playbook_success_rate": round(success / len(execs), 3) if execs else 0.0}


@router.post("/response/{item_id}/approve")
def approve(item_id: str, body: dict = Body(...), ctx: Context = Depends(get_ctx)):
    from db.models import EscalationQueue, PlaybookExecution
    with ctx.session_factory() as s:
        item = s.get(EscalationQueue, item_id)
        if item is None:
            raise HTTPException(404, f"escalation {item_id} not found")
        playbook = body.get("playbook_override") or item.recommended_playbook
        context = {"authorisation": "escalated", "event_ts": _now(),
                   "operator_id": body.get("operator_id", "unknown"),
                   "recommended_playbook": playbook}
        pb = get_playbook(playbook, s, ctx.engine)
        res = pb.execute(item.identity_id, context)
        s.add(PlaybookExecution(
            execution_id=res["execution_id"], playbook=res["playbook"],
            identity_id=res["identity_id"], authorisation=res["authorisation"],
            outcome=res["outcome"], reversal_state=json.dumps(res.get("reversal_state", {})),
            started_at=res.get("started_at"), finished_at=res.get("finished_at")))
        item.status = "APPROVED"
        item.operator_id = body.get("operator_id", "unknown")
        item.resolved_at = _now()
        s.commit()
    return res


@router.post("/response/{item_id}/deny")
def deny(item_id: str, body: dict = Body(...), ctx: Context = Depends(get_ctx)):
    from db.models import EscalationQueue
    with ctx.session_factory() as s:
        item = s.get(EscalationQueue, item_id)
        if item is None:
            raise HTTPException(404, f"escalation {item_id} not found")
        item.status = "REJECTED"
        item.operator_id = body.get("operator_id", "unknown")
        item.resolved_at = _now()
        s.commit()
    return {"status": "REJECTED", "escalation_id": item_id, "reason": body.get("reason", "")}


@router.get("/audit")
def audit(limit: int = 100, ctx: Context = Depends(get_ctx)):
    from db.models import AuditLog
    with ctx.session_factory() as s:
        result = verify_chain(s)
        rows = s.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
        entries = [{"id": r.id, "execution_id": r.execution_id, "step": json.loads(r.step_json),
                    "prev_hash": r.prev_hash, "row_hash": r.row_hash} for r in reversed(rows)]
    return {"verified": result["verified"], "length": result["length"], "entries": entries}
