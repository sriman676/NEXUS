"""Seeded demo identity-graph topology (docs/HIDRA_ENGINE.md §2, NEXUS-BUILD.md §4.1).

Core actors + 3 crown jewels are explicit and stable (the demo depends on them);
filler users/devices/assets are padded deterministically to reach ~60/40/20 scale.
"""
from __future__ import annotations

import random

from core.identity_graph import IdentityGraph

CROWN_JEWELS = {"EXAM_DB": 5, "SCADA_GW": 5, "AD_DC01": 5}
_CORE_ASSETS = {**CROWN_JEWELS, "FILE_SRV": 3, "HR_PORTAL": 2, "HMI_01": 3, "GRADE_API": 3}


def build_demo_graph(seed: int = 42) -> IdentityGraph:
    g = IdentityGraph()
    rng = random.Random(seed)

    # crown jewels + core assets
    for name, crit in _CORE_ASSETS.items():
        g.add_identity("asset", name, {"asset_id": name, "name": name, "criticality": crit})

    # core users
    core_users = [
        ("u_admin_01", "sysadmin", "IT", "HIGH"),
        ("u_priya_hr", "hr_officer", "HR", "MEDIUM"),
        ("u_ops_03", "operator", "OPS", "LOW"),
    ]
    for uid, role, dept, clr in core_users:
        g.add_identity("user", uid, {"user_id": uid, "role": role, "department": dept, "clearance_level": clr})

    # core devices
    for did, os_ in [("dev_admin01", "Windows"), ("dev_priya", "Windows"),
                     ("dev_ops03", "Linux"), ("dev_backup", "Linux"), ("dev_apigw", "Linux")]:
        g.add_identity("device", did, {"device_id": did, "os": os_, "ip": "", "mac": "", "last_seen": ""})

    # service account + api key
    g.add_identity("service_account", "svc_backup",
                   {"sa_id": "svc_backup", "service_name": "backup", "privilege_level": 3})
    g.add_identity("api_key", "api_grade_sync",
                   {"key_hash": "api_grade_sync", "owner_id": "u_admin_01", "scope": "grades", "created_at": ""})

    # core edges
    core_edges = [
        ("u_admin_01", "dev_admin01", "OWNS"), ("u_admin_01", "dev_admin01", "LOGGED_IN_FROM"),
        ("u_admin_01", "AD_DC01", "ACCESSED"), ("u_admin_01", "SCADA_GW", "ACCESSED"),
        ("u_admin_01", "api_grade_sync", "USES"),
        ("dev_admin01", "AD_DC01", "CAN_REACH"), ("dev_admin01", "SCADA_GW", "CAN_REACH"),
        ("dev_admin01", "FILE_SRV", "CAN_REACH"),
        ("u_priya_hr", "dev_priya", "OWNS"), ("u_priya_hr", "HR_PORTAL", "ACCESSED"),
        ("dev_priya", "HR_PORTAL", "CAN_REACH"), ("dev_priya", "FILE_SRV", "CAN_REACH"),
        ("u_ops_03", "dev_ops03", "OWNS"), ("u_ops_03", "SCADA_GW", "ACCESSED"),
        ("dev_ops03", "SCADA_GW", "CAN_REACH"), ("dev_ops03", "HMI_01", "CAN_REACH"),
        ("svc_backup", "dev_backup", "RUNS_AS"),
        ("dev_backup", "FILE_SRV", "CAN_REACH"), ("dev_backup", "EXAM_DB", "CAN_REACH"),
    ]
    for s, d, t in core_edges:
        g.add_relationship(s, d, t, {})

    # deterministic filler to reach demo scale (~60 users, ~40 devices, ~20 assets)
    depts = ["IT", "HR", "OPS", "ENG", "FIN"]
    roles = ["analyst", "clerk", "engineer", "operator", "manager"]
    asset_names = list(_CORE_ASSETS.keys())
    for i in range(20):
        aid = f"ASSET_{i:02d}"
        g.add_identity("asset", aid, {"asset_id": aid, "name": aid, "criticality": rng.randint(1, 3)})
        asset_names.append(aid)
    for i in range(57):   # +3 core = 60 users
        uid = f"u_user_{i:03d}"
        g.add_identity("user", uid, {"user_id": uid, "role": rng.choice(roles),
                                     "department": rng.choice(depts), "clearance_level": rng.choice(["LOW", "MEDIUM"])})
        did = f"dev_user_{i:03d}"
        if i < 35:   # +5 core = 40 devices
            g.add_identity("device", did, {"device_id": did, "os": "Windows", "ip": "", "mac": "", "last_seen": ""})
            g.add_relationship(uid, did, "OWNS", {})
            g.add_relationship(did, rng.choice(asset_names), "CAN_REACH", {})
        g.add_relationship(uid, rng.choice(asset_names), "ACCESSED", {})

    return g
