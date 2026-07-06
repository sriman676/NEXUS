"""Single LLM entry point (docs/LLM_LAYER.md). NIM online / cache / template — never crashes.

The demo runs with the network cable pulled: offline mode resolves cache→template only.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import time

from pydantic import BaseModel

from llm import prompts

log = logging.getLogger("nexus.llm")
CACHE_PATH = "data/fixtures/llm_cache.json"


class LLMResponse(BaseModel):
    text: str
    parsed: dict | list | None = None
    source: str            # "nim" | "cache" | "template"
    prompt_key: str
    latency_ms: int


def _bucket(v):
    return round(v, 1) if isinstance(v, float) else v


def canonical_json(variables: dict) -> str:
    stable = {k: _bucket(v) for k, v in variables.items()}
    return json.dumps(stable, sort_keys=True, separators=(",", ":"), default=str)


def cache_key(prompt_key: str, variables: dict) -> str:
    return hashlib.sha256((prompt_key + canonical_json(variables)).encode()).hexdigest()


def _strip_fences(text: str) -> str:
    t = text.strip()
    if t.startswith("```"):
        t = t.split("\n", 1)[1] if "\n" in t else t
        if t.rstrip().endswith("```"):
            t = t.rstrip()[:-3]
    # drop leading prose before first { or [
    for i, ch in enumerate(t):
        if ch in "{[":
            return t[i:]
    return t


def parse_json_tolerant(text: str):
    try:
        return json.loads(text)
    except Exception:  # noqa: BLE001
        try:
            return json.loads(_strip_fences(text))
        except Exception:  # noqa: BLE001
            return None


# ---------- deterministic templates (facts from variables only) ----------
def _template_text(prompt_key: str, v: dict) -> str:
    if prompt_key == "attribution":
        cands = v.get("candidate_ttps", []) or []
        obj = {
            "ttp_cluster": [{"id": t, "name": t, "confidence": 0.5} for t in cands],
            "campaign_id": "UNATTRIBUTED-CAMPAIGN-1",
            "kill_chain_stage": "Under Assessment",
            "predicted_next_ttps": [],
            "attribution_confidence": 0.5 if cands else 0.2,
            "citations": v.get("chunk_ids", []) or [],
        }
        return json.dumps(obj)
    if prompt_key == "incident_summary":
        obj = {
            "summary": (f"Identity {v.get('identity')} showed anomalous activity affecting "
                        f"{v.get('assets')}. Attributed techniques: {v.get('techniques')}. "
                        f"Automatic actions: {v.get('auto_actions')}. "
                        f"Awaiting approval: {v.get('pending_actions')}."),
            "severity": "HIGH" if v.get("techniques") else "MEDIUM",
            "recommended_next_step": "Review pending approvals and confirm containment.",
        }
        return json.dumps(obj)
    if prompt_key == "next_stage":
        confirmed = set(v.get("confirmed_ttps", []) or [])
        chunk = [t for t in (v.get("chunk_ttps", []) or []) if t not in confirmed][:3]
        obj = {"predicted_next_ttps": [
            {"id": t, "name": t, "rationale": "present in retrieved chunks"} for t in chunk]}
        return json.dumps(obj)
    if prompt_key == "vuln_remediation":
        out = [{"cve_id": c.get("cve_id"),
                "remediation": f"Apply vendor patch for {c.get('product', 'affected product')} "
                               f"and restrict identity access to reachable assets."}
               for c in (v.get("cves", []) or [])]
        return json.dumps(out)
    if prompt_key == "twin_explain":
        return (f"The path {v.get('path')} traverses toward crown-jewel assets. Applying "
                f"{v.get('control_change')} reduces reachable crown jewels from "
                f"{v.get('before')} to {v.get('after')}, cutting the attacker's route.")
    return f"[template:{prompt_key}]"


class LLMClient:
    def __init__(self, settings, cache_path: str = CACHE_PATH):
        self.settings = settings
        self.cache_path = cache_path
        self.cache: dict[str, str] = {}
        if os.path.exists(cache_path):
            try:
                with open(cache_path, encoding="utf-8") as f:
                    self.cache = json.load(f)
            except Exception as e:  # noqa: BLE001
                log.warning("cache load failed: %s", e)

    def _wrap(self, prompt_key: str, text: str, source: str, t0: float) -> LLMResponse:
        parsed = parse_json_tolerant(text) if prompt_key in prompts.EXPECTS_JSON else None
        if prompt_key in prompts.EXPECTS_JSON and parsed is None:
            # unparseable JSON → fall back to template (never crash)
            text = _template_text(prompt_key, {})
            parsed = parse_json_tolerant(text)
            source = "template"
        return LLMResponse(text=text, parsed=parsed, source=source, prompt_key=prompt_key,
                           latency_ms=int((time.time() - t0) * 1000))

    async def complete(self, prompt_key: str, variables: dict) -> LLMResponse:
        if prompt_key not in prompts.PROMPT_KEYS:
            raise ValueError(f"unknown prompt_key {prompt_key}")
        t0 = time.time()
        key = cache_key(prompt_key, variables)

        if self.settings.demo_mode == "online" and self.settings.nvidia_api_key:
            text = await self._try_nim(prompt_key, variables)
            if text is not None:
                self.cache[key] = text        # write-through for the recorder
                return self._wrap(prompt_key, text, "nim", t0)

        if key in self.cache:
            return self._wrap(prompt_key, self.cache[key], "cache", t0)

        return self._wrap(prompt_key, _template_text(prompt_key, variables), "template", t0)

    async def _try_nim(self, prompt_key: str, variables: dict) -> str | None:
        for attempt in range(self.settings.llm_max_retries + 1):
            try:
                return await asyncio.wait_for(
                    asyncio.to_thread(self._nim_sync, prompt_key, variables),
                    timeout=self.settings.llm_timeout_s)
            except Exception as e:  # noqa: BLE001 — timeout/network/api → retry then fall back
                log.warning("NIM attempt %d failed: %s", attempt, e)
        return None

    def _nim_sync(self, prompt_key: str, variables: dict) -> str:
        from openai import OpenAI
        if not self.settings.nim_model:
            raise RuntimeError("NIM_MODEL unset")
        client = OpenAI(base_url=self.settings.nim_base_url, api_key=self.settings.nvidia_api_key)
        resp = client.chat.completions.create(
            model=self.settings.nim_model,
            messages=[{"role": "system", "content": prompts.SYSTEM[prompt_key]},
                      {"role": "user", "content": prompts.render(prompt_key, variables)}],
            temperature=0.2, max_tokens=1024)
        return resp.choices[0].message.content or ""

    def save_cache(self) -> None:
        os.makedirs(os.path.dirname(self.cache_path) or ".", exist_ok=True)
        with open(self.cache_path, "w", encoding="utf-8") as f:
            json.dump(self.cache, f, indent=2)
