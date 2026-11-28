from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    trustfabric_env: str = "development"
    trustfabric_app_name: str = "TRUSTFABRIC Security Platform"
    trustfabric_api_version: str = "1.0.0"

    # PostgreSQL preferred in production; SQLite fallback for local development
    database_url: str = "sqlite:///./trustfabric.db"

    trustfabric_admin_key: str = "tf_admin_dev_change_me_before_prod"
    trustfabric_session_secret: str = "tf_session_secret_dev_change_me_before_prod"

    trustfabric_cors_origins: str = (
        "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173"
    )
    trustfabric_approved_destinations: str = (
        "internal-erp-archive,sec-compliance-bucket,treasury-ledger-sink"
    )
    trustfabric_max_request_bytes: int = 1_048_576
    trustfabric_seed_demo_data: bool = True

    # Stage 1 Security Isolation: legacy FastAPI backend is non-authoritative.
    # It refuses production startup and non-loopback binding unless explicitly opted in locally.
    trustfabric_legacy_python_opt_in: bool = False
    trustfabric_legacy_bind_host: str = "127.0.0.1"

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.trustfabric_cors_origins.split(",") if o.strip()]

    @property
    def approved_destinations_list(self) -> List[str]:
        return [
            d.strip().lower()
            for d in self.trustfabric_approved_destinations.split(",")
            if d.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    return Settings()
