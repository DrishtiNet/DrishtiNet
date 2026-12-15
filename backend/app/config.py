"""
[INPUT]: Process environment and the legacy dotenv file
[OUTPUT]: Runtime settings with an isolated desktop profile and legacy egress opt-ins
[POS]: Selects the profile before database and API initialization
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEFAULT_DB = Path(__file__).resolve().parent.parent / "drishtinet.db"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env",), extra="ignore")

    app_env: Literal["development", "production", "desktop-release"] = "development"
    desktop_data_root: str | None = None
    database_url: str = f"sqlite:///{_DEFAULT_DB}"
    jwt_secret: str = "change-me-drishtinet"
    jwt_access_minutes: int = 15
    jwt_refresh_days: int = 7
    cors_origins: str = "http://localhost:5173,http://localhost:8080"
    legacy_egress: str = ""
    ai_provider: str = "nvidia"
    nvidia_api_key: str = ""
    groq_api_key: str = ""
    anthropic_api_key: str = ""
    nvidia_base_url: str = "https://integrate.api.nvidia.com/v1"
    ai_model: str = ""
    ai_mock: bool = Field(
        default=False,
        description="Use deterministic fallback templates even when development grants external inference",
    )
    ai_max_tokens: int = 2500
    ai_timeout_seconds: float = 45.0
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    nvd_api_key: str = ""
    vulners_key: str = ""
    google_safe_browsing_key: str = ""
    virustotal_key: str = ""
    urltrust_timeout_seconds: float = 10.0
    deepscan_timeout_seconds: float = 120.0
    deepscan_discovery_timeout_seconds: float = 30.0
    deepscan_range_timeout_seconds: float = 180.0
    deepscan_max_hosts: int = 16
    deepscan_max_total_hosts: int = 64
    deepscan_cve_timeout_seconds: float = 10.0
    auto_seed: bool = False
    demo_seed: bool = Field(
        default=False,
        description="Bootstrap initial enterprise network topology, risk zones, and analyst accounts on first startup",
    )
    allow_register: bool = False
    breach_cost_base: float = 50000.0

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def resolved_ai_model(self) -> str:
        if self.ai_model:
            return self.ai_model
        if self.ai_provider == "anthropic":
            return "claude-3-5-sonnet-20241022"
        if self.ai_provider == "nvidia":
            return "meta/llama-3.3-70b-instruct"
        return "llama-3.3-70b-versatile"


@lru_cache
def get_settings() -> Settings:
    if os.environ.get("APP_ENV") == "desktop-release":
        # The desktop supervisor supplies the app data root separately from legacy settings.
        return Settings.model_construct(
            app_env="desktop-release",
            desktop_data_root=os.environ.get("DRISHTI_DESKTOP_DATA_ROOT"),
            database_url="sqlite:///:memory:",
            jwt_secret="",
            cors_origins="",
            legacy_egress="",
            ai_provider="",
            nvidia_base_url="",
            ai_mock=True,
            auto_seed=False,
            demo_seed=False,
            allow_register=False,
        )

    loaded = Settings()
    if loaded.app_env == "desktop-release":
        raise ValueError("Select desktop-release through the APP_ENV process environment")
    if loaded.app_env == "development":
        from app.core.egress import EgressCapability

        allowed = {capability.value for capability in EgressCapability}
        requested = {value.strip() for value in loaded.legacy_egress.split(",") if value.strip()}
        if requested - allowed:
            raise ValueError("LEGACY_EGRESS contains an unknown capability")
    elif loaded.app_env == "production":
        problems: list[str] = []
        if loaded.jwt_secret == "change-me-drishtinet" or len(loaded.jwt_secret) < 32:
            problems.append("jwt_secret is the default or shorter than 32 characters")
        if loaded.database_url.startswith("sqlite"):
            problems.append("database_url uses sqlite")
        if loaded.demo_seed or loaded.auto_seed:
            problems.append("demo_seed and auto_seed must be false")
        if any("*" in origin for origin in loaded.cors_origin_list):
            problems.append("CORS origins cannot include *")
        if problems:
            raise ValueError("Refusing production startup: " + "; ".join(problems))
    return loaded


settings = get_settings()

