"""Build ChromaDB collections (docs/RAG.md §5). Called by scripts/setup_demo.py."""
from __future__ import annotations

import logging

from rag.ingest import (
    auto_update_attack, build_technique_document, load_advisories, load_techniques,
    write_subset, SUBSET_PATH,
)
from rag.retrieve import ChromaClient

log = logging.getLogger("nexus.rag")


def ingest_attack(client: ChromaClient) -> tuple[int, str]:
    auto_update_attack()   # refresh from the live ATT&CK distribution when stale (offline-safe)
    techniques, source = load_techniques()
    if source == "attack-stix-full":
        n = write_subset(techniques)   # refresh committed fallback from real data
        log.info("wrote %d-technique subset → %s", n, SUBSET_PATH)
    docs, metas, ids = [], [], []
    for t in techniques:
        doc, meta = build_technique_document(t)
        docs.append(doc)
        metas.append(meta)
        ids.append(t["id"])
    client.upsert("attck_techniques", docs, metas, ids)
    return len(ids), source


def ingest_advisories(client: ChromaClient) -> int:
    advisories = load_advisories()
    if not advisories:
        log.info("no CERT-In advisories found (folder empty) — skipping")
        return 0
    client.upsert("certin_advisories",
                  [a["text"] for a in advisories],
                  [{"advisory_id": a["id"]} for a in advisories],
                  [a["id"] for a in advisories])
    return len(advisories)


def setup_rag(persist_dir: str = "./chroma_store") -> dict:
    client = ChromaClient(persist_dir)
    n_attack, source = ingest_attack(client)
    n_adv = ingest_advisories(client)
    counts = {"attck_techniques": n_attack, "certin_advisories": n_adv, "source": source}
    log.info("RAG ingest: %s", counts)
    for q in ["password spray", "lateral movement", "data exfiltration",
              "privilege escalation", "valid accounts"]:
        hits = client.query("attck_techniques", q, n_results=1)
        top = hits[0]["metadata"]["technique_id"] if hits else "—"
        log.info("smoke query %-22s → %s", q, top)
    return counts


def refresh_corpora(persist_dir: str = "./chroma_store", force: bool = False) -> dict:
    """Scheduler-callable: auto-update ATT&CK then re-ingest changed techniques (idempotent upsert)."""
    info = auto_update_attack(force=force)
    if not info.get("updated"):
        return info
    client = ChromaClient(persist_dir)
    n, source = ingest_attack(client)
    info["reingested"] = n
    return info


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print(setup_rag())
