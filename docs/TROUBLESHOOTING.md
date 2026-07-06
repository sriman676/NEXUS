# TROUBLESHOOTING — Known Failure Modes & Fixes
> Compiled so Opus doesn't rediscover these mid-build. Items marked ⚠️ are from general experience, not verified against the exact versions you'll install — confirm behavior against installed packages.

## ChromaDB
- ⚠️ API churn between versions (client construction, `query` return shape). Rule: probe the installed version in a REPL before writing `rag/`; pin what works.
- ⚠️ First `sentence-transformers` use downloads the embedding model — do this in `setup_rag.py` (build time, network OK), never lazily at demo time. Verify the model files land under a cacheable dir; commit-or-document the cache path.
- Empty collection query → handle gracefully (return []), don't assume ≥k results.

## Streamlit
- Reruns the whole script per interaction: keep API calls cheap, cache with `st.cache_data(ttl=refresh_interval)`, and never hold DB connections in page code — always through the API.
- Buttons fire on rerun quirks: guard actions with `st.session_state` flags so Approve can't double-fire (API idempotency is the backstop).
- ⚠️ pyvis embeds via raw HTML component; height/scroll issues are common. Build the plotly-network fallback FIRST, add pyvis only if it behaves.
- Multipage: page files must be in `dashboard/pages/` with numeric prefixes; `st.set_page_config` first Streamlit call on each page.

## FastAPI / async
- Sync SDK calls (openai, sklearn, chroma) inside async routes block the loop → wrap with `asyncio.to_thread` or make those paths sync-route (`def` not `async def` lets FastAPI threadpool them).
- Background asyncio task in lifespan: keep a reference, cancel on shutdown, wrap body in try/except-log or a silent crash kills scheduling.

## SQLite
- Concurrent API+dashboard access: `PRAGMA journal_mode=WAL` + a short `busy_timeout`. One writer at a time — the orchestrator lock (ORCHESTRATOR.md §4) already serializes cycles.
- SQLAlchemy: `check_same_thread=False` for the FastAPI threadpool; sessions per-request via dependency.

## scikit-learn
- `decision_function` sign/scale varies by lens — normalize to [0,1] with the TRAINING-set min/max, persist those bounds with the model (joblib bundle), or scores drift between runs.
- ⚠️ IsolationForest determinism requires both `random_state` and stable feature order — the FEATURE_COLUMNS order test guards this.

## NVIDIA NIM
- ⚠️ Unverified from here: base URL, model catalog, rate limits, param support. Verify on build.nvidia.com before P4. Free-tier keys may be rate-limited — `record_llm_cache.py` should backoff-and-retry, and the cache means you only pay this cost once.

## Windows-specific (owner may build on Windows)
- Use `pathlib` everywhere, no hardcoded `/`; `python -m venv .venv` + `.venv\Scripts\activate`; if `uvicorn --reload` misbehaves with the background task, run without `--reload` for demos.
