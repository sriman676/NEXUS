"""NEXUS settings contract (docs/CONFIG.md). One Settings object, injected — never scattered os.getenv."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # --- mode ---
    demo_mode: str = "offline"                 # offline | online
    evolve_enabled: bool = True

    # --- LLM (NVIDIA NIM via OpenAI-compatible SDK) ---
    nvidia_api_key: str = ""
    nim_base_url: str = "https://integrate.api.nvidia.com/v1"   # VERIFY on build.nvidia.com (CLAUDE.md §2.5)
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

    # extra env keys (e.g. LOG_LEVEL) are tolerated, not required
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()   # constructed once; import and pass down
