"""ATT&CK + CERT-In ingestion into ChromaDB (docs/RAG.md §1-3).

Real MITRE data only — never invent technique text. Live STIX download at build/setup;
committed data/fixtures/attck_subset.json (~40 real techniques) is the offline fallback.
"""
from __future__ import annotations

import json
import logging
import os

log = logging.getLogger("nexus.rag")

# Canonical distribution (VERIFY at build — mitre-attack/attack-stix-data is the current one).
ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
              "master/enterprise-attack/enterprise-attack.json")
SUBSET_PATH = "data/fixtures/attck_subset.json"

# Scenario TTPs (must round-trip) + adjacent families for a useful ~40-technique subset.
SCENARIO_TIDS = ["T1110", "T1078", "T1078.004", "T1021", "T1005", "T1041"]
RELEVANT_TACTICS = {
    "credential-access", "initial-access", "lateral-movement", "privilege-escalation",
    "discovery", "collection", "exfiltration", "persistence", "defense-evasion",
    "command-and-control",
}


def download_attack(save_path: str) -> bool:
    """Cache the STIX bundle. Skip if present. Return False on failure (caller uses subset)."""
    if os.path.exists(save_path):
        return True
    try:
        import requests
        os.makedirs(os.path.dirname(save_path) or ".", exist_ok=True)
        with requests.get(ATTACK_URL, stream=True, timeout=60) as r:
            r.raise_for_status()
            with open(save_path, "wb") as f:
                for chunk in r.iter_content(chunk_size=1 << 20):
                    f.write(chunk)
        return True
    except Exception as e:   # noqa: BLE001 — any network/parse failure → fallback
        log.warning("ATT&CK download failed (%s); using committed subset", e)
        return False


def _tid(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id", "").startswith("T"):
            return ref["external_id"]
    return None


def parse_attack_techniques(json_path: str) -> list[dict]:
    with open(json_path, encoding="utf-8") as f:
        bundle = json.load(f)
    out: list[dict] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        tid = _tid(obj)
        if not tid:
            continue
        tactics = [p.get("phase_name") for p in obj.get("kill_chain_phases", [])
                   if p.get("kill_chain_name") == "mitre-attack"]
        out.append({
            "id": tid,
            "name": obj.get("name", ""),
            "tactics": tactics,
            "description": (obj.get("description", "") or "")[:500],
            "detection": (obj.get("x_mitre_detection", "") or "")[:300],
            "platforms": obj.get("x_mitre_platforms", []) or [],
            "data_sources": obj.get("x_mitre_data_sources", []) or [],
        })
    return out


def build_technique_document(t: dict) -> tuple[str, dict]:
    tactic = ", ".join(t["tactics"]) or "n/a"
    doc = (f"Technique: {t['id']} - {t['name']}\n"
           f"Tactic: {tactic}\n"
           f"Description: {t['description']}\n"
           f"Detection: {t['detection']}\n"
           f"Data sources: {', '.join(t['data_sources']) or 'n/a'}\n"
           f"Platforms: {', '.join(t['platforms']) or 'n/a'}")
    meta = {
        "technique_id": t["id"],
        "name": t["name"],
        "tactic": tactic,
        "platforms": ", ".join(t["platforms"]),
        "data_sources": ", ".join(t["data_sources"]),
    }
    return doc, meta


def select_subset(techniques: list[dict], cap: int = 40) -> list[dict]:
    """Scenario TTPs + relevant-tactic techniques, deterministic order, capped."""
    by_id = {t["id"]: t for t in techniques}
    chosen: dict[str, dict] = {tid: by_id[tid] for tid in SCENARIO_TIDS if tid in by_id}
    for t in sorted(techniques, key=lambda x: x["id"]):
        if len(chosen) >= cap:
            break
        if t["id"] in chosen:
            continue
        if set(t["tactics"]) & RELEVANT_TACTICS:
            chosen[t["id"]] = t
    return list(chosen.values())


def write_subset(techniques: list[dict], path: str = SUBSET_PATH) -> int:
    subset = select_subset(techniques)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(subset, f, indent=2)
    return len(subset)


def load_techniques(cache_path: str = "data/raw/enterprise-attack.json") -> tuple[list[dict], str]:
    """Return (techniques, source_label). Full bundle if available/downloadable, else committed subset."""
    if download_attack(cache_path):
        try:
            return parse_attack_techniques(cache_path), "attack-stix-full"
        except Exception as e:   # noqa: BLE001
            log.warning("parse failed (%s); using subset", e)
    with open(SUBSET_PATH, encoding="utf-8") as f:
        return json.load(f), "attck_subset"


def load_advisories(folder: str = "data/fixtures/certin_advisories") -> list[dict]:
    """Ingest owner-supplied .txt/.md advisories. Empty folder → []."""
    out: list[dict] = []
    if not os.path.isdir(folder):
        return out
    for fn in sorted(os.listdir(folder)):
        if fn.lower().endswith((".txt", ".md")):
            with open(os.path.join(folder, fn), encoding="utf-8", errors="ignore") as f:
                out.append({"id": fn, "text": f.read()[:2000]})
    return out
