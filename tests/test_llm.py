"""P4 LLM-layer tests (docs/TESTING.md §3-P4). NIM fully mocked — no network."""
import json

import pytest

from config import Settings
from llm import prompts
from llm.client import LLMClient, cache_key


def _offline_client(tmp_path):
    return LLMClient(Settings(demo_mode="offline"), cache_path=str(tmp_path / "cache.json"))


SAMPLE = {
    "attribution": {"identity_role": "hr", "evidence": ["x"], "candidate_ttps": ["T1078"], "chunk_ids": ["T1078"]},
    "next_stage": {"confirmed_ttps": ["T1078"], "chunk_ttps": ["T1021", "T1005"]},
    "incident_summary": {"identity": "u", "assets": ["A"], "techniques": ["T1078"], "auto_actions": [], "pending_actions": []},
    "twin_explain": {"path": "a->b", "control_change": "disable x", "before": 2, "after": 0},
    "vuln_remediation": {"cves": [{"cve_id": "CVE-2021-1", "product": "P"}]},
}


@pytest.mark.asyncio
async def test_every_prompt_key_resolves_offline(tmp_path):
    client = _offline_client(tmp_path)
    for key in prompts.PROMPT_KEYS:
        resp = await client.complete(key, SAMPLE[key])
        assert resp.source in {"cache", "template"}
        assert resp.text
        if key in prompts.EXPECTS_JSON:
            assert resp.parsed is not None
            json.dumps(resp.parsed)   # serialisable


@pytest.mark.asyncio
async def test_offline_never_raises_on_unknown_vars(tmp_path):
    client = _offline_client(tmp_path)
    # minimal/empty variables must not crash the template path
    resp = await client.complete("attribution", {"identity_role": "x", "evidence": [],
                                                  "candidate_ttps": [], "chunk_ids": []})
    assert resp.parsed is not None


def test_cache_key_stable_and_float_bucketed():
    k1 = cache_key("attribution", {"score": 0.6123, "role": "hr"})
    k2 = cache_key("attribution", {"role": "hr", "score": 0.5987})   # both bucket to 0.6
    assert k1 == k2


@pytest.mark.asyncio
async def test_unknown_prompt_key_raises(tmp_path):
    client = _offline_client(tmp_path)
    with pytest.raises(ValueError):
        await client.complete("nope", {})


@pytest.mark.asyncio
async def test_nim_timeout_falls_back_to_template(tmp_path, monkeypatch):
    settings = Settings(demo_mode="online", nvidia_api_key="k", nim_model="m")
    client = LLMClient(settings, cache_path=str(tmp_path / "c.json"))

    def _boom(prompt_key, variables):
        raise TimeoutError("simulated NIM timeout")

    monkeypatch.setattr(client, "_nim_sync", _boom)
    resp = await client.complete("attribution", SAMPLE["attribution"])
    assert resp.source == "template"      # cache empty → template
    assert resp.parsed is not None


@pytest.mark.asyncio
async def test_nim_success_shape_and_writethrough(tmp_path, monkeypatch):
    settings = Settings(demo_mode="online", nvidia_api_key="k", nim_model="m")
    client = LLMClient(settings, cache_path=str(tmp_path / "c.json"))
    payload = json.dumps({"ttp_cluster": [], "campaign_id": "UNATTRIBUTED-CAMPAIGN-1",
                          "kill_chain_stage": "x", "predicted_next_ttps": [],
                          "attribution_confidence": 0.4, "citations": []})
    monkeypatch.setattr(client, "_nim_sync", lambda pk, v: payload)
    resp = await client.complete("attribution", SAMPLE["attribution"])
    assert resp.source == "nim"
    assert cache_key("attribution", SAMPLE["attribution"]) in client.cache   # write-through
