"""Playbook registry (docs/PLAYBOOKS.md §registry)."""
from __future__ import annotations

from playbooks.definitions import (
    RevokeCredential, IsolateEndpoint, BlockIp, SnapshotState, EscalateHuman,
)

PLAYBOOK_REGISTRY = {
    "revoke_credential": RevokeCredential,   # PB-1
    "isolate_endpoint": IsolateEndpoint,     # PB-2
    "block_ip": BlockIp,                     # PB-3
    "snapshot_state": SnapshotState,         # PB-4
    "escalate_human": EscalateHuman,         # PB-5
}


def get_playbook(name: str, session, engine):
    if name not in PLAYBOOK_REGISTRY:
        raise ValueError(f"unknown playbook {name}")
    return PLAYBOOK_REGISTRY[name](session, engine)
