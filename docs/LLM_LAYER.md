# LLM_LAYER — Client, Cache, Prompt Registry (deep-dive)
> `llm/client.py` + `llm/prompts.py` + `data/fixtures/llm_cache.json`. ONE entry point; the demo must run with the network cable pulled.

## 1. Client contract
```python
class LLMClient:
    def __init__(self, settings, cache_path): ...
    async def complete(self, prompt_key: str, variables: dict) -> LLMResponse

class LLMResponse(BaseModel):
    text: str
    parsed: dict | None        # JSON-parsed if the prompt expects JSON
    source: str                # "nim" | "cache" | "template"
    prompt_key: str
    latency_ms: int
```
`source` is persisted (attributions.llm_used) and shown subtly in the UI ("live" / "cached") — honest demos beat impressive ones when judges probe.

## 2. Resolution order
```
key = sha256(prompt_key + canonical_json(variables))
online mode:  try NIM (timeout 20s, 1 retry) → on any failure: cache[key] → template
offline mode: cache[key] → template
```
Template = deterministic, clearly-generic response per prompt_key built only from `variables` facts (never fabricated specifics). Every prompt_key MUST have a template — unit test enumerates them.

## 3. NIM call (online)
```python
from openai import OpenAI   # VERIFY installed openai SDK exposes this client class + chat.completions API shape before writing (CLAUDE.md §2.1)
client = OpenAI(base_url=settings.nim_base_url, api_key=settings.nvidia_api_key)
resp = client.chat.completions.create(
    model=settings.nim_model,
    messages=[{"role":"system","content":SYSTEM[prompt_key]},
              {"role":"user","content":render(prompt_key, variables)}],
    temperature=0.2, max_tokens=1024)
```
⚠️ I am not certain of the exact current NIM base URL, model catalog, or whether all NIM models accept `temperature` — verify all three against NVIDIA's current docs at build time. Wrap the sync SDK call with `asyncio.to_thread` (or use the SDK's async client if the installed version provides one — check).

## 4. Canonicalisation (cache keys must be stable)
`canonical_json` = `json.dumps(vars, sort_keys=True, separators=(",",":"), default=str)`. Exclude volatile fields (timestamps, uuids) from `variables` — pass stable facts only (identity role, feature names/buckets, retrieved chunk ids). Bucket floats (e.g. score→1 decimal) so replays hit the cache. Test: two replays produce identical cache keys.

## 5. JSON repair ladder (for prompts expecting JSON)
1. `json.loads(text)` → done.
2. Strip ```json fences / leading prose → retry parse.
3. One repair round-trip: re-prompt "Return ONLY the corrected JSON for: <text>" (online only).
4. Give up → `parsed=None`, caller uses its template path. Never crash on bad JSON.

## 6. Prompt registry — `llm/prompts.py`
```python
SYSTEM: dict[str, str]      # ATTRIBUTION_SYSTEM, INCIDENT_SUMMARY_SYSTEM, TWIN_EXPLAIN_SYSTEM,
                            # NEXT_STAGE_SYSTEM, VULN_REMEDIATION_SYSTEM
USER_TEMPLATES: dict[str, str]   # str.format templates; variables documented per key
EXPECTS_JSON: set[str]
```
Verbatim system prompts live in NEXUS-BUILD.md §7 (attribution/summary/twin). Add:
**NEXT_STAGE_SYSTEM:** "Given confirmed ATT&CK techniques and retrieved technique chunks, list the 1–3 most likely NEXT techniques in this kill chain. Only IDs present in the retrieved chunks. Strict JSON: {predicted_next_ttps:[{id,name,rationale}]}."
**VULN_REMEDIATION_SYSTEM:** "For each CVE record provided, write a one-sentence remediation action using only the provided fields. No invented version numbers. Strict JSON list."

## 7. Recorder — `scripts/record_llm_cache.py`
Runs in online mode: replay silent_vault + silent_vault_b, run one twin sim, one vuln ranking, one evolve narrative → every `complete()` writes through to `llm_cache.json`. Prints a coverage report: prompt_keys exercised vs registry (must be 100% before recording the video). Owner runs once; commit the cache file.

## 8. Tests
- offline: every prompt_key returns source∈{cache,template}, non-empty, parseable when EXPECTS_JSON.
- cache determinism (see §4).
- NIM path fully mocked (no network in CI): assert request shape + fallback on raised timeout.
