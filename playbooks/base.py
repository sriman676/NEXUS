"""Playbook base — identity-scoped, SIMULATED, hash-chained, reversible (docs/PLAYBOOKS.md)."""
from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone

from playbooks.audit import append_audit


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PlaybookBase(ABC):
    name: str = "base"
    description: str = ""
    blast_radius: int = 5
    estimated_duration_seconds: int = 1
    requires_human_approval: bool = False

    def __init__(self, session, hidra_engine):
        self.session = session
        self.engine = hidra_engine
        self.execution_id = str(uuid.uuid4())
        self._steps: list[dict] = []

    @abstractmethod
    def execute(self, identity_id: str, context: dict) -> dict: ...

    def _log_step(self, step_name: str, action: str, result: str, details: dict) -> None:
        step = {"action_id": str(uuid.uuid4()), "timestamp": context_ts(details),
                "agent": "response_agent", "playbook": self.name, "step": step_name,
                "action": action, "result": result, "details": details}
        self._steps.append(step)
        append_audit(self.session, self.execution_id, step)

    def _finish(self, identity_id: str, context: dict, reversal_state: dict, outcome: str = "success") -> dict:
        return {
            "execution_id": self.execution_id, "playbook": self.name, "identity_id": identity_id,
            "blast_radius": self.blast_radius, "outcome": outcome,
            "authorisation": context.get("authorisation", "autonomous"),
            "reversal_state": reversal_state, "steps": self._steps,
            "started_at": context.get("_started_at", _now()), "finished_at": _now(),
        }


def context_ts(details: dict) -> str:
    # deterministic when the caller passes a stable event ts, else wall clock
    return details.get("event_ts") or _now()
