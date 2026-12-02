"""Settings loaded from environment variables (and an optional .env file)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

try:  # python-dotenv is optional at runtime
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # pragma: no cover
    pass

ROOT = Path(__file__).resolve().parents[2]  # repo root


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    frontend_dir: Path
    serve_frontend: bool
    cors_origins: list[str]
    db_path: str
    store_inputs: bool
    max_input_chars: int
    rate_limit_per_min: int
    # LLM
    llm_provider: str  # none | anthropic | gemini
    llm_model: str
    anthropic_api_key: str
    gemini_api_key: str
    llm_timeout: float
    # Integrations
    virustotal_api_key: str
    google_safe_browsing_key: str
    hibp_api_key: str
    nvd_lookup: bool
    nvd_api_key: str


def load_settings() -> Settings:
    provider = os.getenv("LLM_PROVIDER", "none").strip().lower()
    default_model = {"anthropic": "claude-sonnet-5-5", "gemini": "gemini-2.0-flash"}.get(provider, "")
    return Settings(
        data_dir=Path(os.getenv("DATA_DIR", ROOT / "data")),
        frontend_dir=Path(os.getenv("FRONTEND_DIR", ROOT / "frontend")),
        serve_frontend=_bool("SERVE_FRONTEND", True),
        cors_origins=[o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:8080,http://127.0.0.1:8080").split(",") if o.strip()],
        db_path=os.getenv("DB_PATH", str(ROOT / "backend" / "cyberguard.db")),
        store_inputs=_bool("STORE_INPUTS", False),
        max_input_chars=int(os.getenv("MAX_INPUT_CHARS", "4000")),
        rate_limit_per_min=int(os.getenv("RATE_LIMIT_PER_MIN", "60")),
        llm_provider=provider,
        llm_model=os.getenv("LLM_MODEL", default_model),
        anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", ""),
        gemini_api_key=os.getenv("GEMINI_API_KEY", ""),
        llm_timeout=float(os.getenv("LLM_TIMEOUT", "30")),
        virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY", ""),
        google_safe_browsing_key=os.getenv("GOOGLE_SAFE_BROWSING_KEY", ""),
        hibp_api_key=os.getenv("HIBP_API_KEY", ""),
        nvd_lookup=_bool("NVD_LOOKUP", False),
        nvd_api_key=os.getenv("NVD_API_KEY", ""),
    )
