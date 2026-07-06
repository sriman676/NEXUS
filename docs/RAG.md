# RAG Pipeline — Implementation Specification (v2, merged)
> MITRE ATT&CK + CERT-In for the Attribution Agent. Local embeddings, no external embedding API. Offline-safe.

## 1. Corpora
| Corpus | Use | Source | Fallback |
|---|---|---|---|
| MITRE ATT&CK Enterprise | TTP attribution | official STIX/JSON from MITRE's GitHub distribution (VERIFY exact repo/path at build — `mitre/cti` historically, `mitre-attack/attack-stix-data` is the newer canonical one; confirm which resolves) | committed `attck_subset.json` (~40 techniques) |
| CERT-In advisories | India-specific campaign context | owner-collected files in `data/fixtures/certin_advisories/` | empty folder OK |

Do not invent technique text or advisory content. If the live download fails, use the committed subset and log it.

## 2. ChromaDB — `rag/retrieve.py` (client) + `rag/ingest.py`
```python
import chromadb
COLLECTIONS = {"attck_techniques": "mitre_attack_enterprise",
               "certin_advisories": "cert_in_advisories"}

class ChromaClient:
    def __init__(self, persist_dir="./chroma_store"):
        self.client = chromadb.PersistentClient(path=persist_dir)   # VERIFY PersistentClient API against installed chromadb version (CLAUDE.md §2.1)
    def get_collection(self, key): ...   # metadata={"hnsw:space":"cosine"}
    def upsert(self, key, documents, metadatas, ids): ...
    def query(self, key, query_text, n_results=6) -> list[dict]     # {document, metadata, distance}
```
Embeddings: Chroma default `all-MiniLM-L6-v2` (local, via sentence-transformers) — zero API dependency. Adequate for ATT&CK similarity.

## 3. Ingestion — `rag/ingest.py`
```python
def download_attack(save_path) -> None          # cache; skip if present; fall back to subset on failure
def parse_attack_techniques(json_path) -> list[dict]
    # per technique: id (T####), name, tactic(s), description(≤500 chars), detection, platforms, data_sources
def build_technique_document(t) -> tuple[str, dict]
    # doc: "Technique: {id} - {name}\nTactic: {tactic}\nDescription: {desc}\nDetection: {detection}\nData sources: {ds}\nPlatforms: {pf}"
    # metadata: {technique_id, tactic, platforms, data_sources}
```
Chunk = one technique. `id` field MUST be the real T-number (round-trip tested in P3/P5).

## 4. Retrieval for attribution — `rag/retrieve.py`
```python
def query_for_attribution(anomaly_features: dict, identity_profile: dict, n_results=6) -> list[dict]
```
Query construction (append clauses by signal):
- `exfil_ratio > 2.0` → "data exfiltration large outbound bytes"
- `new_device_flag` → "lateral movement new device access"
- `privilege_esc_count > 0` → "privilege escalation"
- `failed_auth_count > 5` → "brute force credential stuffing password spray"
- always append `identity_profile["role"]` + clearance.

```python
def query_next_stage(confirmed_ttps: list[str]) -> list[dict]     # "techniques following {ttps} in kill chain"
def build_attribution_context(anomaly_features, identity_profile) -> str   # formatted block for the LLM prompt
```

## 5. Ingestion script — `rag/setup_rag.py` (called by setup_demo.py)
Download/parse ATT&CK → upsert; ingest advisories → upsert; print counts + run 5 smoke queries. Test: query "password spray" returns a brute-force technique chunk.
