"""P3 RAG tests (docs/TESTING.md §3-P3). Network-free: ingests the committed subset."""
import json

import pytest

from rag.ingest import SUBSET_PATH, build_technique_document, SCENARIO_TIDS
from rag.retrieve import ChromaClient


@pytest.fixture
def rag_client(tmp_path):
    client = ChromaClient(persist_dir=str(tmp_path / "chroma"))
    with open(SUBSET_PATH, encoding="utf-8") as f:
        techs = json.load(f)
    docs, metas, ids = [], [], []
    for t in techs:
        doc, meta = build_technique_document(t)
        docs.append(doc); metas.append(meta); ids.append(t["id"])
    client.upsert("attck_techniques", docs, metas, ids)
    return client, {t["id"] for t in techs}


def test_ingest_count_positive(rag_client):
    client, _ = rag_client
    assert client.count("attck_techniques") > 0


def test_password_spray_returns_brute_force(rag_client):
    client, _ = rag_client
    hits = client.query("attck_techniques", "password spray", n_results=3)
    assert hits
    joined = " ".join(h["metadata"]["technique_id"] + " " + h["document"].lower() for h in hits)
    assert "T1110" in joined or "brute" in joined


def test_scenario_tids_round_trip(rag_client):
    _, ids = rag_client
    for tid in SCENARIO_TIDS:
        assert tid in ids, f"scenario T-ID {tid} missing from corpus"


def test_empty_advisories_ingests_cleanly(tmp_path):
    from rag.setup_rag import ingest_advisories
    client = ChromaClient(persist_dir=str(tmp_path / "chroma2"))
    assert ingest_advisories(client) == 0   # empty folder → clean 0, no raise


def test_subset_has_scenario_ids_file():
    with open(SUBSET_PATH, encoding="utf-8") as f:
        ids = {t["id"] for t in json.load(f)}
    assert set(SCENARIO_TIDS).issubset(ids)
