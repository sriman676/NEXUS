"""The five SIMULATED playbooks (docs/PLAYBOOKS.md §the five). State changes + logs only."""
from __future__ import annotations

from playbooks.base import PlaybookBase

# Internal SOC ranges that PB-3 must never block (safety check).
_INTERNAL_RANGES = ("10.", "192.168.", "172.16.")


class RevokeCredential(PlaybookBase):
    name = "revoke_credential"
    description = "Revoke identity credentials/api-keys, invalidate sessions, force reset."
    blast_radius = 1

    def execute(self, identity_id: str, context: dict) -> dict:
        ets = {"event_ts": context.get("event_ts")}
        prior = {"active_sessions": context.get("active_sessions", 1), "force_reset": False}
        self._log_step("revoke_keys", "revoke_api_keys", "success",
                       {"identity_id": identity_id, **ets})
        self._log_step("invalidate_sessions", "invalidate_active_sessions", "success",
                       {"identity_id": identity_id, "sessions": prior["active_sessions"], **ets})
        self._log_step("force_reset", "set_force_password_reset", "success",
                       {"identity_id": identity_id, **ets})
        return self._finish(identity_id, context, reversal_state=prior)


class IsolateEndpoint(PlaybookBase):
    name = "isolate_endpoint"
    description = "Firewall-deny the identity's devices and mark identity ISOLATED (risk→1.0)."
    blast_radius = 2

    def execute(self, identity_id: str, context: dict) -> dict:
        ets = {"event_ts": context.get("event_ts")}
        devices = context.get("devices", [])
        prior = {"isolated": False, "devices": devices}
        for d in devices:
            self._log_step("deny_device", "firewall_deny", "success",
                           {"identity_id": identity_id, "device": d, **ets})
        self._log_step("mark_isolated", "set_identity_isolated", "success",
                       {"identity_id": identity_id, "forced_risk": 1.0, **ets})
        return self._finish(identity_id, context, reversal_state=prior)


class BlockIp(PlaybookBase):
    name = "block_ip"
    description = "Perimeter-deny external source IPs (skips internal SOC ranges)."
    blast_radius = 2

    def execute(self, identity_id: str, context: dict) -> dict:
        ets = {"event_ts": context.get("event_ts")}
        ips = context.get("src_ips", [])
        blocked, skipped = [], []
        for ip in ips:
            if any(ip.startswith(r) for r in _INTERNAL_RANGES):
                skipped.append(ip)
                self._log_step("skip_internal", "skip_internal_ip", "skipped",
                               {"ip": ip, **ets})
            else:
                blocked.append(ip)
                self._log_step("block_ip", "perimeter_deny", "success", {"ip": ip, **ets})
        return self._finish(identity_id, context, reversal_state={"blocked": blocked, "skipped": skipped})


class SnapshotState(PlaybookBase):
    name = "snapshot_state"
    description = "Forensic evidence package: identity node+edges, last events, risk breakdown."
    blast_radius = 1

    def execute(self, identity_id: str, context: dict) -> dict:
        ets = {"event_ts": context.get("event_ts")}
        forensic_id = f"forensic_{self.execution_id[:8]}"
        pkg = {"forensic_id": forensic_id, "identity_id": identity_id,
               "risk": context.get("risk_breakdown", {}),
               "trigger_event": context.get("event_id")}
        self._log_step("snapshot", "forensic_snapshot", "success", {**pkg, **ets})
        return self._finish(identity_id, context, reversal_state={"forensic_id": forensic_id})


class EscalateHuman(PlaybookBase):
    name = "escalate_human"
    description = "Create escalation record for human approval; NO containment until decided."
    blast_radius = 0
    requires_human_approval = True

    def execute(self, identity_id: str, context: dict) -> dict:
        ets = {"event_ts": context.get("event_ts")}
        self._log_step("escalate", "create_escalation", "pending",
                       {"identity_id": identity_id,
                        "recommended_playbook": context.get("recommended_playbook"), **ets})
        return self._finish(identity_id, context,
                            reversal_state={}, outcome="pending")
