"""Application configuration loaded from environment variables."""

from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings separated from business logic."""

    app_name: str = "CloudChangeGuard"
    service_name: str = "CloudChangeGuard API"
    app_version: str = "0.1.0"
    app_env: str = "development"
    api_v1_prefix: str = "/api/v1"
    project_phase: str = "Phase 1 - Project Foundation Setup"
    backend_host: str = "0.0.0.0"
    backend_port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    gcp_project_id: str = ""
    gcp_inventory_mode: str = "real"
    policy_block_on_new_critical_finding: bool = True
    policy_block_min_new_confirmed_path_score: int = 80
    policy_warn_min_path_score: int = 40
    policy_block_on_risk_delta: int = 30
    policy_warn_on_noncritical_finding: bool = True
    policy_warn_on_incomplete_data: bool = True
    max_terraform_plan_bytes: int = 2_097_152

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origins_list(self) -> List[str]:
        """Parse comma-separated CORS origins into a clean list."""
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
