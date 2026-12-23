"""Centralized configuration for SentinelGate loaded from environment / .env."""

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SentinelGate"
    upstream_url: str = "http://127.0.0.1:8001"

    # Auth & Rate Limiting
    api_keys: str = "dev-key-123,test-key-456"
    rate_limit_rpm: int = 30
    redis_url: str = "redis://localhost:6379/0"

    # Security Policies
    pii_action: Literal["redact", "block", "log"] = "redact"
    injection_threshold: float = 0.75
    enable_ml_detector: bool = False
    onnx_model_dir: str = ""

    # Audit DB
    audit_db_path: str = "sentinelgate_audit.db"

    @property
    def valid_api_keys(self) -> set[str]:
        return {k.strip() for k in self.api_keys.split(",") if k.strip()}


@lru_cache
def get_settings() -> Settings:
    return Settings()
