"""Vuln Agent — identity-weighted CVE prioritisation (docs/AGENTS.md §4, NEXUS-BUILD §5.4).

Offline-first: reads the committed `data/fixtures/cve_snapshot.json` (REAL NVD ids only,
fetched from NVD 2.0 at build time). Online (DEMO_MODE=online): optional live NVD refresh.
NEVER fabricates CVE ids/CVSS — if the fixture is empty the queue is filled with clearly
labelled ``SAMPLE-DATA-NOT-REAL`` rows the dashboard renders behind a warning ribbon.

The novel bit (docs/AGENTS.md §4.3): a medium CVE on a box reachable by a HIGH/CRITICAL-risk
identity outranks a high CVE on an isolated box —
    priority = CVSS_normalised × asset_criticality_factor × (1 + privilege_amplifier)
"""
from __future__ import annotations

import json
import logging
import os
import ssl
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from core.identity_graph import CROWN_JEWELS
from core.risk_scorer import level_for

log = logging.getLogger("nexus.agent.vuln")

CVE_FIXTURE = "data/fixtures/cve_snapshot.json"
SAMPLE_PREFIX = "SAMPLE-DATA-NOT-REAL"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# build-time / online-refresh keyword searches (Windows AD, OT/SCADA, web stacks)
NVD_KEYWORDS = ["microsoft active directory", "windows server privilege escalation",
                "scada", "apache http server", "openssl"]

_OT_TOKENS = ("scada", "ics", "plc", "modbus", "hmi", "simatic", "siemens", "schneider")
_WEB_TOKENS = ("apache", "http", "nginx", "openssl", "php", "web")


# ---------- weighting (module-level for testability) ----------
def affected_devices(cve: dict, graph) -> list[str]:
    """Resolve a CVE to demo-graph nodes. Explicit `affected_nodes` wins; else map product
    strings to device OS / OT+web assets (demo asset mapping — CVE ids/CVSS stay real)."""
    explicit = [n for n in cve.get("affected_nodes", []) if n in graph.g]
    if explicit:
        return explicit
    blob = " ".join(cve.get("products", []) + [cve.get("description", "")]).lower()
    nodes: list[str] = []
    if any(t in blob for t in _OT_TOKENS):
        nodes += [n for n in ("SCADA_GW", "HMI_01") if n in graph.g]
    if any(t in blob for t in _WEB_TOKENS):
        nodes += [n for n in ("GRADE_API", "HR_PORTAL") if n in graph.g]
    if "windows" in blob:
        nodes += [n for n, d in graph.g.nodes(data=True)
                  if d.get("node_type") == "device" and str(d.get("os", "")).lower() == "windows"]
    if "linux" in blob:
        nodes += [n for n, d in graph.g.nodes(data=True)
                  if d.get("node_type") == "device" and str(d.get("os", "")).lower() == "linux"]
    return list(dict.fromkeys(nodes))


def asset_criticality_factor(nodes: list[str], graph) -> float:
    """Max criticality (÷5) of assets AT or reachable-from the affected nodes."""
    crits = [1]
    for n in nodes:
        d = graph.g.nodes.get(n, {})
        if d.get("node_type") == "asset":
            crits.append(int(d.get("criticality", 1)))
        else:  # device → assets it can reach
            for a in graph.get_identity_neighbours(n, depth=1):
                ad = graph.g.nodes.get(a, {})
                if ad.get("node_type") == "asset":
                    crits.append(int(ad.get("criticality", 1)))
    return max(crits) / 5.0 if nodes else 0.2


def privilege_amplifier(nodes: list[str], graph, high_risk_ids: set[str]) -> float:
    """+0.5 if a HIGH/CRITICAL-risk identity can EXPLOIT (sits on) an affected node,
    +0.3 if one can merely REACH it, else 0."""
    node_set = set(nodes)
    for ident in high_risk_ids:
        if any(graph.g.has_edge(ident, n) for n in node_set):
            return 0.5
    for ident in high_risk_ids:
        if node_set & set(graph.get_identity_neighbours(ident, depth=2)):
            return 0.3
    return 0.0


def priority(cvss: float, crit_factor: float, amplifier: float) -> float:
    return round((cvss / 10.0) * crit_factor * (1.0 + amplifier), 4)


def standing_risk_level(identity_id: str, graph) -> str:
    """Standing exposure risk (privilege + lateral reach, NO live anomaly) — the vuln scan
    runs proactively with no active alert. Deviation logged in PROGRESS.md."""
    scope = graph.get_access_scope(identity_id)
    priv = scope["privilege_level"] / 4.0
    blast = graph.compute_blast_radius(identity_id)
    maxcrit = graph.max_reachable_criticality(identity_id)
    lateral = 0.5 * min(1.0, blast / 20.0) + 0.5 * min(1.0, maxcrit / 5.0)
    return level_for(0.5 * priv + 0.5 * lateral)


# ---------- NVD 2.0 fetch (real ids only) ----------
def _cvss_of(cve: dict) -> float | None:
    m = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if m.get(key):
            return float(m[key][0]["cvssData"]["baseScore"])
    return None


def _products_of(cve: dict) -> list[str]:
    prods: set[str] = set()
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if len(parts) > 4:
                    prods.add(f"{parts[3]}:{parts[4]}")
    return sorted(prods)[:6]


def fetch_nvd(keyword: str, limit: int = 30, timeout: int = 30) -> list[dict]:
    """Fetch REAL CVE records from NVD 2.0 for a keyword. Returns [] on any network failure."""
    url = f"{NVD_API}?keywordSearch={urllib.parse.quote(keyword)}&resultsPerPage={limit}"
    try:
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(url, timeout=timeout, context=ctx) as resp:  # noqa: S310
            data = json.load(resp)
    except Exception as e:  # noqa: BLE001 — offline/ratelimit → caller falls back to fixture
        log.warning("NVD fetch failed for %r: %s", keyword, e)
        return []
    out = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cvss = _cvss_of(cve)
        if not cve.get("id") or cvss is None:
            continue
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        out.append({"cve_id": cve["id"], "cvss": cvss, "products": _products_of(cve),
                    "description": desc[:300], "real": True})
    return out


def build_fixture(path: str = CVE_FIXTURE) -> int:
    """Build-time helper: populate the committed fixture from live NVD. Returns count."""
    seen: dict[str, dict] = {}
    for kw in NVD_KEYWORDS:
        for rec in fetch_nvd(kw):
            seen.setdefault(rec["cve_id"], rec)
    cves = sorted(seen.values(), key=lambda c: c["cve_id"])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cves, f, indent=2)
    log.info("wrote %d real CVEs to %s", len(cves), path)
    return len(cves)


def _sample_cves() -> list[dict]:
    """Loud, clearly-fake placeholders (fixture missing) — dashboard shows a warning ribbon."""
    return [{"cve_id": f"{SAMPLE_PREFIX}-{i}", "cvss": c, "products": ["sample:sample"],
             "description": "SAMPLE DATA — populate data/fixtures/cve_snapshot.json from NVD.",
             "real": False}
            for i, c in enumerate([9.8, 8.1, 7.5, 6.5, 5.3], 1)]


class VulnAgent:
    """On-demand / scheduled (every 6h simulated-time). Not part of the per-event pipeline."""
    name = "vuln_agent"

    def __init__(self, engine, llm_client, session_factory, settings):
        self.engine = engine
        self.llm = llm_client
        self.session_factory = session_factory
        self.settings = settings

    def load_cves(self) -> list[dict]:
        if self.settings.demo_mode == "online":
            live: dict[str, dict] = {}
            for kw in NVD_KEYWORDS:
                for rec in fetch_nvd(kw):
                    live.setdefault(rec["cve_id"], rec)
            if live:
                return list(live.values())
            log.warning("online NVD refresh empty; falling back to fixture")
        if os.path.exists(CVE_FIXTURE):
            with open(CVE_FIXTURE, encoding="utf-8") as f:
                cves = json.load(f)
            if cves:
                return cves
        log.warning("cve_snapshot.json missing/empty → SAMPLE-DATA-NOT-REAL placeholders")
        return _sample_cves()

    def filter_relevant(self, cves: list[dict]) -> list[dict]:
        graph = self.engine.graph
        out = []
        for cve in cves:
            nodes = affected_devices(cve, graph)
            if nodes or not cve.get("real", True):   # keep sample rows visible even if unmapped
                out.append({**cve, "affected_nodes": nodes})
        return out

    def _high_risk_ids(self) -> set[str]:
        g = self.engine.graph.g
        return {n for n, d in g.nodes(data=True)
                if d.get("node_type") in ("user", "service_account")
                and standing_risk_level(n, self.engine.graph) in ("HIGH", "CRITICAL")}

    def prioritise(self, cves: list[dict]) -> list[dict]:
        graph, high = self.engine.graph, self._high_risk_ids()
        ranked = []
        for cve in cves:
            nodes = cve.get("affected_nodes", [])
            crit = asset_criticality_factor(nodes, graph)
            amp = privilege_amplifier(nodes, graph, high)
            ranked.append({**cve, "asset_criticality": round(crit, 4),
                           "privilege_amplifier": amp,
                           "priority": priority(cve["cvss"], crit, amp)})
        ranked.sort(key=lambda c: c["priority"], reverse=True)
        for i, c in enumerate(ranked, 1):
            c["priority_rank"] = i
        return ranked

    async def llm_rank_summary(self, ranked: list[dict], top: int = 10) -> None:
        cves = [{"cve_id": c["cve_id"], "product": (c.get("products") or ["affected product"])[0]}
                for c in ranked[:top]]
        resp = await self.llm.complete("vuln_remediation", {"cves": cves})
        by_id = {r.get("cve_id"): r.get("remediation") for r in (resp.parsed or [])}
        for c in ranked[:top]:
            c["remediation_guidance"] = by_id.get(c["cve_id"], "")

    def write_queue(self, ranked: list[dict]) -> None:
        from db.models import VulnQueue
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.session_factory() as s:
            for c in ranked:
                guidance = c.get("remediation_guidance", "")
                if not c.get("real", True):
                    guidance = f"[{SAMPLE_PREFIX}] {guidance}"
                s.merge(VulnQueue(
                    cve_id=c["cve_id"], cvss=c["cvss"],
                    affected_products=json.dumps(c.get("products", [])),
                    identity_risk_weight=c.get("privilege_amplifier", 0.0),
                    priority_rank=c["priority_rank"], remediation_guidance=guidance,
                    computed_at=now))
            s.commit()

    async def run_cycle(self) -> list[dict]:
        ranked = self.prioritise(self.filter_relevant(self.load_cves()))
        await self.llm_rank_summary(ranked)
        self.write_queue(ranked)
        log.info("vuln queue: %d cves, top=%s", len(ranked),
                 ranked[0]["cve_id"] if ranked else None)
        return ranked
