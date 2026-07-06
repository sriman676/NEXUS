"""Attribution router (docs/API.md §4). Static paths declared before /{cluster_id}."""
from __future__ import annotations

import json
import os
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException

from api.deps import Context, get_ctx
from rag.ingest import SUBSET_PATH

router = APIRouter()
TAG = "attribution"


def _tid_tactics() -> dict:
    if os.path.exists(SUBSET_PATH):
        with open(SUBSET_PATH, encoding="utf-8") as f:
            return {t["id"]: t.get("tactic", "") for t in json.load(f)}
    return {}


def _attr(r) -> dict:
    return {"id": r.id, "event_id": r.event_id, "identity_id": r.identity_id,
            "ttp_cluster": json.loads(r.ttp_cluster), "campaign_id": r.campaign_id,
            "kill_chain_stage": r.kill_chain_stage,
            "predicted_next_ttps": json.loads(r.predicted_next_ttps or "[]"),
            "attribution_confidence": r.attribution_confidence,
            "citations": json.loads(r.citations or "[]"), "llm_used": bool(r.llm_used), "ts": r.ts}


@router.get("/attribution/feed")
def feed(limit: int = 20, ctx: Context = Depends(get_ctx)):
    from db.models import Attribution
    with ctx.session_factory() as s:
        rows = s.query(Attribution).order_by(Attribution.ts.desc()).limit(limit).all()
    return [_attr(r) for r in rows]


@router.get("/attribution/attack-map")
def attack_map(ctx: Context = Depends(get_ctx)):
    from db.models import Attribution
    tactics = _tid_tactics()
    counts: Counter = Counter()
    with ctx.session_factory() as s:
        for (cluster,) in s.query(Attribution.ttp_cluster).all():
            for t in json.loads(cluster):
                counts[t["id"]] += 1
    return {"techniques": [{"id": tid, "count": c, "tactic": tactics.get(tid, "")}
                           for tid, c in counts.most_common()]}


@router.get("/attribution/active-campaigns")
def active_campaigns(ctx: Context = Depends(get_ctx)):
    from db.models import Attribution
    camps: dict[str, set] = {}
    with ctx.session_factory() as s:
        for cid, iid in s.query(Attribution.campaign_id, Attribution.identity_id).all():
            camps.setdefault(cid or "UNATTRIBUTED", set()).add(iid)
    profile = ctx.engine.scorer.profile
    return [{"campaign_id": cid, "targeted_identities": sorted(ids), "weight_profile": profile}
            for cid, ids in camps.items()]


@router.get("/attribution/{cluster_id}")
def get_attribution(cluster_id: str, ctx: Context = Depends(get_ctx)):
    from db.models import Attribution
    with ctx.session_factory() as s:
        r = s.get(Attribution, cluster_id) or \
            s.query(Attribution).filter_by(event_id=cluster_id).first()
    if r is None:
        raise HTTPException(404, f"attribution {cluster_id} not found")
    return _attr(r)
