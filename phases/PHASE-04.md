# PHASE 4 — LLM layer
Open docs/LLM_LAYER.md (entire file is the contract) + NEXUS-BUILD.md §6–7.
Before writing the NIM path: check NVIDIA's current docs for base URL + an available instruct model IF network access allows; otherwise implement against the OpenAI-compatible shape verified from the INSTALLED openai SDK, leave base URL/model to env, and record in PROGRESS.md: "NIM endpoint unverified — owner must confirm before online use."
Build: `llm/prompts.py` (all 5 system prompts + user templates + EXPECTS_JSON), `llm/client.py` (resolution order, canonical cache keys, JSON repair ladder, source labeling), `scripts/record_llm_cache.py` (with coverage report).
`tests/test_llm.py` per TESTING.md §3-P4 (NIM fully mocked).
SELF-REVIEW LOOP, GATES: pytest green · offline `complete()` works for every prompt_key · commit `P4: llm layer`.
STOP.
