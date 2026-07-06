# REQUIREMENTS — Python Dependencies (v2, merged)
> Version numbers below are STARTING POINTS. Per CLAUDE.md §2, verify each against the installed package at build time, then freeze working versions with `pip freeze`. Do not trust these pins blindly.

```txt
# Core framework
fastapi
uvicorn[standard]
pydantic
pydantic-settings
python-dotenv

# LLM — NVIDIA NIM via OpenAI-compatible SDK (NO langgraph, NO anthropic SDK)
openai                       # points at NIM base_url; model from env NIM_MODEL

# ML / anomaly detection
scikit-learn
numpy
pandas
scipy
joblib

# RAG / vector DB
chromadb
sentence-transformers        # local embeddings (all-MiniLM-L6-v2)

# Identity graph
networkx

# Database (SQLite — no Postgres, no psycopg2)
sqlalchemy

# HTTP
httpx
requests

# Dashboard
streamlit
plotly
pyvis                        # graph viz; verify Streamlit embed at build, else fall back to plotly network

# Utilities
tenacity                     # LLM retry
```

## Removed vs v1 (deliberate)
`langgraph`, `langchain-core`, `langchain-anthropic`, `anthropic`, `psycopg2-binary`. Reasons: plain async orchestrator (NEXUS-BUILD.md §2.1), NVIDIA NIM instead of Anthropic, SQLite instead of Postgres.

## Install + verify (P0)
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -c "import fastapi, chromadb, streamlit, networkx, sklearn, openai; print('OK')"
pip freeze > requirements.lock.txt      # commit both
```

## NVIDIA NIM notes (verify at build — CLAUDE.md §2.5)
- OpenAI SDK with custom `base_url` (believed `https://integrate.api.nvidia.com/v1` — CONFIRM on build.nvidia.com).
- `NIM_MODEL` and `NVIDIA_API_KEY` come from `.env`; never hardcode a model string.
- Offline default (`DEMO_MODE=offline`) needs neither key nor network.
