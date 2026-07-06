"""ChromaDB client + attribution retrieval (docs/RAG.md §2, §4)."""
from __future__ import annotations

import chromadb

COLLECTIONS = {
    "attck_techniques": "mitre_attack_enterprise",
    "certin_advisories": "cert_in_advisories",
    "nexus_incidents": "nexus_institutional_memory",   # EVOLVE write-back (P9)
}


class ChromaClient:
    def __init__(self, persist_dir: str = "./chroma_store"):
        self.client = chromadb.PersistentClient(path=persist_dir)

    def get_collection(self, key: str):
        return self.client.get_or_create_collection(
            COLLECTIONS.get(key, key), metadata={"hnsw:space": "cosine"})

    def upsert(self, key: str, documents: list[str], metadatas: list[dict], ids: list[str]) -> None:
        if not documents:
            return
        self.get_collection(key).upsert(documents=documents, metadatas=metadatas, ids=ids)

    def count(self, key: str) -> int:
        return self.get_collection(key).count()

    def query(self, key: str, query_text: str, n_results: int = 6) -> list[dict]:
        col = self.get_collection(key)
        n = min(n_results, max(1, col.count()))
        if col.count() == 0:
            return []
        res = col.query(query_texts=[query_text], n_results=n)
        out: list[dict] = []
        for doc, meta, dist in zip(res["documents"][0], res["metadatas"][0], res["distances"][0]):
            out.append({"document": doc, "metadata": meta, "distance": dist})
        return out


def _query_clauses(anomaly_features: dict, identity_profile: dict, extra_terms: str = "") -> str:
    clauses: list[str] = []
    if anomaly_features.get("exfil_ratio", 0) > 2.0:
        clauses.append("data exfiltration large outbound bytes over C2")
    if anomaly_features.get("new_device_flag"):
        clauses.append("remote services lateral movement new device valid accounts")
    if anomaly_features.get("privilege_esc_count", 0) > 0:
        clauses.append("privilege escalation valid accounts")
    if anomaly_features.get("failed_auth_count", 0) >= 1:
        clauses.append("brute force credential stuffing password spray")
    # event content (command/process) grounds retrieval in real signals
    if extra_terms:
        clauses.append(extra_terms)
    clauses.append(str(identity_profile.get("role", "")))
    return " ".join(c for c in clauses if c).strip() or "suspicious activity"


def query_for_attribution(anomaly_features: dict, identity_profile: dict,
                          n_results: int = 6, client: ChromaClient | None = None,
                          extra_terms: str = "") -> list[dict]:
    client = client or ChromaClient()
    return client.query("attck_techniques",
                        _query_clauses(anomaly_features, identity_profile, extra_terms), n_results)


def query_next_stage(confirmed_ttps: list[str], n_results: int = 4,
                     client: ChromaClient | None = None) -> list[dict]:
    client = client or ChromaClient()
    q = f"techniques following {', '.join(confirmed_ttps)} in the attack kill chain"
    return client.query("attck_techniques", q, n_results)


def build_attribution_context(anomaly_features: dict, identity_profile: dict,
                              client: ChromaClient | None = None) -> str:
    chunks = query_for_attribution(anomaly_features, identity_profile, client=client)
    return "\n\n".join(f"[chunk {i}] {c['document']}" for i, c in enumerate(chunks))
