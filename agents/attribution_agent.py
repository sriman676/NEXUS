"""Attribution Agent — RAG + LLM with corpus-validated T-IDs (docs/AGENTS.md §2)."""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone

from agents.base import AttributionResult, BaseAgent, PipelineState
from core.features import extract_features, FEATURE_COLUMNS
from rag.ingest import SUBSET_PATH
from rag.retrieve import query_for_attribution, query_next_stage

log = logging.getLogger("nexus.agent.attribution")

# Internal RFC1918 ranges (external source = not internal).
_INTERNAL = ("10.", "192.168.", "172.16.")
_PRIV_TOKENS = ("priv", "domain admins", "whoami", "net group")


def _external(ip: str) -> bool:
    return bool(ip) and not any(ip.startswith(r) for r in _INTERNAL)


def _signal_hints(event: dict) -> list[str]:
    """Behavioral signature → candidate ATT&CK technique (detection-engineering, not fabrication).

    Every id here is validated to exist in the ingested corpus before use (round-trip gate).
    """
    cmd = str(event.get("command", "")).lower()
    proc = str(event.get("process", "")).lower()
    ip = event.get("src_ip", "")
    et = event.get("event_type")
    hints: list[str] = []
    if et == "auth" and not event.get("success", True):
        hints.append("T1110")            # brute force / password spray
    if et == "auth" and event.get("success") and _external(ip):
        hints.append("T1078")            # valid accounts
    if any(t in cmd for t in _PRIV_TOKENS):
        hints.append("T1078.004")        # cloud/priv valid-account use
    if "psexec" in proc or "connect" in cmd or "enum shares" in cmd:
        hints.append("T1021")            # remote services / lateral movement
    if "sqlcmd" in proc or "select" in cmd:
        hints.append("T1005")            # data from local system
    if event.get("bytes_out", 0) > 100_000_000 or "curl" in proc or "upload" in cmd:
        hints.append("T1041")            # exfiltration over C2
    return hints

# tactic (ATT&CK phase) → human kill-chain stage label
_STAGE = {
    "reconnaissance": "Reconnaissance", "initial-access": "Initial Access",
    "execution": "Execution", "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation", "defense-evasion": "Defense Evasion",
    "credential-access": "Credential Access", "discovery": "Discovery",
    "lateral-movement": "Lateral Movement", "collection": "Collection",
    "command-and-control": "Command and Control", "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def _feat_dict(event: dict) -> dict:
    v = extract_features(event)[0]
    return {FEATURE_COLUMNS[i]: float(v[i]) for i in range(len(FEATURE_COLUMNS))}


class AttributionAgent(BaseAgent):
    name = "attribution_agent"

    def __init__(self, engine, llm_client, chroma_client, session_factory, settings):
        self.engine = engine
        self.llm = llm_client
        self.chroma = chroma_client
        self.session_factory = session_factory
        self.settings = settings
        self.tid_names = self._load_tid_names()

    @staticmethod
    def _load_tid_names() -> dict:
        if os.path.exists(SUBSET_PATH):
            with open(SUBSET_PATH, encoding="utf-8") as f:
                return {t["id"]: t["name"] for t in json.load(f)}
        return {}

    async def run(self, state: PipelineState) -> PipelineState:
        if state.anomaly_event is None:
            return state
        try:
            identity_id = state.identity_id
            attrs = self.engine.graph.g.nodes.get(identity_id, {})
            profile = {"role": attrs.get("role", "unknown"),
                       "clearance": attrs.get("clearance_level", "LOW")}
            feats = _feat_dict(state.raw_event)
            extra = f"{state.raw_event.get('command', '')} {state.raw_event.get('process', '')}".strip()
            chunks = query_for_attribution(feats, profile, client=self.chroma, extra_terms=extra)
            corpus_tids = [c["metadata"]["technique_id"] for c in chunks if c.get("metadata")]

            # behavioral hints (validated against the corpus) + semantic retrieval context
            valid_corpus = set(corpus_tids) | set(self.tid_names)
            hints = [t for t in _signal_hints(state.raw_event) if t in valid_corpus]
            candidates = hints + [t for t in corpus_tids if t not in hints]
            evidence = [f for f, z in (state.anomaly_event.top_features or [])]

            resp = await self.llm.complete("attribution", {
                "identity_role": profile["role"], "evidence": evidence,
                "candidate_ttps": candidates[:6], "chunk_ids": candidates[:6]})
            parsed = resp.parsed or {}

            # anti-hallucination gate: keep only corpus-present T-IDs; hints lead (high confidence)
            cluster = [{"id": t, "name": self.tid_names.get(t, t), "confidence": 0.8} for t in hints]
            for t in parsed.get("ttp_cluster", []):
                if t.get("id") in valid_corpus and t["id"] not in hints:
                    cluster.append(t)
            if not cluster and candidates:
                cluster = [{"id": candidates[0], "name": self.tid_names.get(candidates[0], candidates[0]),
                            "confidence": 0.4}]

            stage = self._stage_from(chunks) if not hints else self._stage_for_hints(hints)
            predicted = await self._predict_next([c["id"] for c in cluster])
            campaign = parsed.get("campaign_id") or "UNATTRIBUTED-CAMPAIGN-1"

            # EVOLVE E5: institutional memory — a similar confirmed incident attributes faster
            citations = list(corpus_tids[:6])
            confidence = float(parsed.get("attribution_confidence", 0.5))
            past = self._recall_incident(extra, profile["role"])
            if past:
                citations.insert(0, past)
                confidence = min(1.0, confidence + 0.15)

            result = AttributionResult(
                event_id=state.anomaly_event.event_id, identity_id=identity_id,
                ttp_cluster=cluster, campaign_id=campaign, kill_chain_stage=stage,
                predicted_next_ttps=predicted,
                attribution_confidence=confidence,
                citations=citations, timestamp=datetime.now(timezone.utc),
                llm_used=(resp.source == "nim"))
            state.attribution = result
            self.engine.scorer.update_threat_environment([c["id"] for c in cluster])
            self._persist(result, resp.source == "nim")
            log.info("attribution identity=%s stage=%s ttps=%s", identity_id, stage,
                     [c["id"] for c in cluster])
        except Exception as e:  # noqa: BLE001 — attribution failure must not block response
            state.errors.append({"agent": self.name, "error": str(e)})
            log.exception("attribution agent failed")
        return state

    _HINT_STAGE = {
        "T1110": "Credential Access", "T1078": "Initial Access", "T1078.004": "Privilege Escalation",
        "T1021": "Lateral Movement", "T1005": "Collection", "T1041": "Exfiltration",
    }

    def _stage_for_hints(self, hints: list[str]) -> str:
        for h in hints:
            if h in self._HINT_STAGE:
                return self._HINT_STAGE[h]
        return "Unknown"

    def _recall_incident(self, extra_terms: str, role: str) -> str | None:
        """Query nexus_incidents (EVOLVE write-back). Returns a citation id for a close match."""
        if self.chroma is None:
            return None
        try:
            hits = self.chroma.query("nexus_incidents", f"{extra_terms} {role}".strip(), n_results=1)
            if hits and hits[0].get("distance", 1.0) < 0.6:   # cosine distance → similar
                return f"incident:{(hits[0].get('metadata') or {}).get('identity', 'past')}"
        except Exception:  # noqa: BLE001 — memory recall is best-effort
            pass
        return None

    def _stage_from(self, chunks: list[dict]) -> str:
        for c in chunks:
            tactic = (c.get("metadata") or {}).get("tactic", "").split(",")[0].strip()
            if tactic in _STAGE:
                return _STAGE[tactic]
        return "Unknown"

    async def _predict_next(self, confirmed: list[str]) -> list[str]:
        if not confirmed:
            return []
        try:
            nxt = query_next_stage(confirmed, client=self.chroma)
            chunk_tids = [c["metadata"]["technique_id"] for c in nxt if c.get("metadata")]
            resp = await self.llm.complete("next_stage",
                                           {"confirmed_ttps": confirmed, "chunk_ttps": chunk_tids})
            parsed = resp.parsed or {}
            return [p["id"] for p in parsed.get("predicted_next_ttps", []) if p.get("id") in set(chunk_tids)]
        except Exception:  # noqa: BLE001
            return []

    def _persist(self, r: AttributionResult, llm_used: bool) -> None:
        from db.models import Attribution
        with self.session_factory() as s:
            aid = f"{r.event_id}_attr"
            if s.get(Attribution, aid):
                return
            s.add(Attribution(
                id=aid, event_id=r.event_id, identity_id=r.identity_id,
                ttp_cluster=json.dumps(r.ttp_cluster), campaign_id=r.campaign_id,
                kill_chain_stage=r.kill_chain_stage,
                predicted_next_ttps=json.dumps(r.predicted_next_ttps),
                attribution_confidence=r.attribution_confidence,
                citations=json.dumps(r.citations), llm_used=1 if llm_used else 0,
                ts=r.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ")))
            s.commit()
