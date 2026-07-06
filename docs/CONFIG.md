# CONFIG — Settings Contract
> `config.py` (pydantic-settings) + `.env.example`. One settings object, injected — never `os.getenv` scattered in code.

## config.py
```python
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    # --- mode ---
    demo_mode: str = "offline"                 # offline | online
    evolve_enabled: bool = True

    # --- LLM (NVIDIA NIM via OpenAI-compatible SDK) ---
    nvidia_api_key: str = ""
    nim_base_url: str = "https://integrate.api.nvidia.com/v1"   # VERIFY on build.nvidia.com at build time (CLAUDE.md §2.5)
    nim_model: str = ""                        # REQUIRED for online mode; from .env; never hardcode
    llm_timeout_s: int = 20
    llm_max_retries: int = 1

    # --- detection / risk ---
    anomaly_threshold: float = 0.65            # base; per-cohort overrides live in config_versions (EVOLVE)
    risk_high_threshold: float = 0.75
    blast_radius_limit: int = 5
    auto_playbook_blast_max: int = 2

    # --- EVOLVE bounds (immutable at runtime) ---
    evolve_threshold_min: float = 0.50
    evolve_threshold_max: float = 0.80
    evolve_threshold_step: float = 0.02
    evolve_weight_step: float = 0.01
    evolve_weight_drift_cap: float = 0.05
    evolve_cycle_sim_minutes: int = 15

    # --- storage ---
    database_url: str = "sqlite:///data/nexus.db"
    chroma_persist_dir: str = "./chroma_store"
    models_dir: str = "./models"

    # --- data ---
    seed: int = 42
    baseline_days: int = 7
    events_per_day: int = 200

    # --- api/ui ---
    api_base_url: str = "http://localhost:8000"

    class Config: env_file = ".env"

settings = Settings()   # constructed once in main.py / setup scripts and passed down
```

## .env.example (commit this; .env is git-ignored)
```env
DEMO_MODE=offline
EVOLVE_ENABLED=true

# Online mode only — get key at build.nvidia.com; pick a currently-listed instruct model
NVIDIA_API_KEY=
NIM_MODEL=
# NIM_BASE_URL=            # only if docs differ from default

DATABASE_URL=sqlite:///data/nexus.db
CHROMA_PERSIST_DIR=./chroma_store
LOG_LEVEL=INFO
```

## Rules
- EVOLVE mutates **per-cohort thresholds and CARW weights via config_versions rows**, never this Settings object; Settings holds the immutable bounds.
- Any setting read in >1 module gets a test asserting both read the same source.
- `TODO(owner)`: fill NVIDIA_API_KEY + NIM_MODEL before running `scripts/record_llm_cache.py`.
