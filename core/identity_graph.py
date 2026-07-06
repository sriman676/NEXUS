"""Identity Graph — NetworkX DiGraph of users, devices, service accounts, API keys, assets.

Contract: docs/HIDRA_ENGINE.md §2. Every agent queries risk before acting; the twin
operates on a COPY of this graph (never mutates the live one).
"""
from __future__ import annotations

import json

import networkx as nx

NODE_TYPES = {
    "user": ["user_id", "role", "department", "clearance_level"],
    "device": ["device_id", "os", "ip", "mac", "last_seen"],
    "service_account": ["sa_id", "service_name", "privilege_level"],
    "api_key": ["key_hash", "owner_id", "scope", "created_at"],
    "asset": ["asset_id", "name", "criticality"],   # criticality 1–5; crown jewels: EXAM_DB, SCADA_GW, AD_DC01
}
EDGE_TYPES = {
    "LOGGED_IN_FROM": ("user", "device"),
    "OWNS": ("user", "device"),
    "USES": ("user", "api_key"),
    "RUNS_AS": ("service_account", "device"),
    "AUTHENTICATED_BY": ("user", "service_account"),
    "ACCESSED": ("user", "asset"),
    "CAN_REACH": ("device", "asset"),
}
CROWN_JEWELS = {"EXAM_DB", "SCADA_GW", "AD_DC01"}

# Coarse privilege ordinal used by the risk scorer.
_CLEARANCE_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


class IdentityGraph:
    def __init__(self) -> None:
        self.g = nx.DiGraph()

    # ---- construction ----
    def add_identity(self, node_type: str, node_id: str, attributes: dict) -> None:
        if node_type not in NODE_TYPES:
            raise ValueError(f"unknown node_type {node_type}")
        self.g.add_node(node_id, node_type=node_type, **attributes)

    def add_relationship(self, src_id: str, dst_id: str, edge_type: str, metadata: dict | None = None) -> None:
        if edge_type not in EDGE_TYPES:
            raise ValueError(f"unknown edge_type {edge_type}")
        self.g.add_edge(src_id, dst_id, edge_type=edge_type, **(metadata or {}))

    # ---- queries ----
    def get_identity_neighbours(self, node_id: str, depth: int = 2) -> list[str]:
        if node_id not in self.g:
            return []
        reach = nx.single_source_shortest_path_length(self.g, node_id, cutoff=depth)
        return [n for n, d in reach.items() if d > 0]

    def compute_blast_radius(self, node_id: str) -> int:
        """Count of distinct nodes reachable within depth=2 (directed)."""
        return len(self.get_identity_neighbours(node_id, depth=2))

    def get_access_scope(self, identity_id: str) -> dict:
        if identity_id not in self.g:
            return {"systems": [], "privilege_level": 0, "lateral_reach": 0}
        reachable = self.get_identity_neighbours(identity_id, depth=2)
        systems = [n for n in reachable if self.g.nodes[n].get("node_type") == "asset"]
        attrs = self.g.nodes[identity_id]
        priv = attrs.get("privilege_level")
        if priv is None:
            priv = _CLEARANCE_RANK.get(str(attrs.get("clearance_level", "")).upper(), 1)
        return {"systems": systems, "privilege_level": int(priv), "lateral_reach": len(reachable)}

    def max_reachable_criticality(self, identity_id: str) -> int:
        scope = self.get_access_scope(identity_id)
        crits = [int(self.g.nodes[a].get("criticality", 1)) for a in scope["systems"]]
        return max(crits) if crits else 1

    # ---- persistence ----
    def to_json(self) -> str:
        return json.dumps(nx.node_link_data(self.g, edges="links"), sort_keys=True)

    def load_json(self, graph_json: str) -> None:
        self.g = nx.node_link_graph(json.loads(graph_json), directed=True, edges="links")

    def save_snapshot(self, session) -> None:
        from db.models import IdentityGraphSnapshot
        row = IdentityGraphSnapshot(
            graph_json=self.to_json(),
            node_count=self.g.number_of_nodes(),
            edge_count=self.g.number_of_edges(),
        )
        session.add(row)
        session.commit()

    def load_snapshot(self, session, timestamp: str = "latest") -> None:
        from db.models import IdentityGraphSnapshot
        q = session.query(IdentityGraphSnapshot)
        row = q.order_by(IdentityGraphSnapshot.id.desc()).first() if timestamp == "latest" \
            else q.filter(IdentityGraphSnapshot.snapshot_time == timestamp).first()
        if row:
            self.load_json(row.graph_json)

    def copy(self) -> "IdentityGraph":
        """Deep copy for the Digital Twin — mutations never touch the live graph."""
        clone = IdentityGraph()
        clone.g = self.g.copy()
        return clone
