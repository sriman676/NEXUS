"""Agent framework: PipelineState, AgentResult, BaseAgent, result models (docs/AGENTS.md §0)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from pydantic import BaseModel

from core.risk_scorer import RiskScore


class AnomalyEvent(BaseModel):
    event_id: str
    identity_id: str
    anomaly_score: float
    risk_level: str
    top_features: list[tuple[str, float]]   # per-feature z-score contribution — UI explainability
    timestamp: datetime
    source_event: dict


class AttributionResult(BaseModel):
    event_id: str
    identity_id: str
    ttp_cluster: list[dict]                 # [{id, name, confidence}] — validated against corpus
    campaign_id: str | None = None
    kill_chain_stage: str = "Unknown"
    predicted_next_ttps: list[str] = []
    attribution_confidence: float = 0.0
    citations: list[str] = []
    timestamp: datetime
    llm_used: bool = False


@dataclass
class PipelineState:
    identity_id: str
    raw_event: dict
    risk: RiskScore | None = None
    anomaly_event: AnomalyEvent | None = None
    attribution: AttributionResult | None = None
    playbook_selected: str | None = None
    playbook_result: dict | None = None
    escalate: bool = False
    errors: list[dict] = field(default_factory=list)


@dataclass
class AgentResult:
    agent: str
    verdict: str
    confidence: float
    evidence: list[dict]
    llm_used: bool


class BaseAgent:
    name: str = "base"

    async def run(self, state: PipelineState) -> PipelineState:  # pragma: no cover - abstract
        raise NotImplementedError
