"""
Application configuration.

Centralizes all environment-driven settings, including the critical
TARGET AUTHORIZATION allowlist that prevents this tool from being used
against systems the operator does not own or have written permission
to test.
"""
from __future__ import annotations

from pathlib import Path
from secrets import token_urlsafe
from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field, field_validator

BACKEND_DIR = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=BACKEND_DIR / ".env", extra="ignore")

    # --- App ---
    APP_NAME: str = "Automated Web Application Vulnerability Scanner"
    ENV: str = "development"
    DEBUG: bool = False

    # --- Database ---
    DATABASE_URL: str = "sqlite:///./scanner.db"

    # --- Auth ---
    JWT_SECRET_KEY: str = Field(default_factory=lambda: token_urlsafe(48))
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 12  # 12 hours
    ALLOW_REGISTRATION: bool = True
    GOOGLE_CLIENT_ID: str = ""
    GOOGLE_CLIENT_SECRET: str = ""
    GOOGLE_REDIRECT_URI: str = ""

    # --- Administrator account ---
    ADMIN_NAME: str = "Administrator"
    ADMIN_EMAIL: str = "admin@gmail.com"
    ADMIN_PASSWORD: str = "admin@123456"

    # --- CORS ---
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # --- Target authorization allowlist (CRITICAL SAFETY CONTROL) ---
    # Comma separated list of hostnames the scanner is permitted to target.
    # Defaults cover local/dev deliberately-vulnerable apps only.
    AUTHORIZED_TARGETS: str = "localhost,127.0.0.1,::1"

    # Accepted for compatibility with old .env files. Private addresses
    # still require explicit approval; this switch cannot widen scope.
    ALLOW_PRIVATE_NETWORK_TARGETS: bool = False  # legacy; never bypasses the allowlist
    TARGET_PROFILES_FILE: str | None = None  # operator-owned JSON; no credentials in scan records

    # --- Crawl / scan safety limits ---
    MAX_CRAWL_DEPTH_LIMIT: int = Field(default=5, ge=0, le=5)
    MAX_PAGES_LIMIT: int = Field(default=200, ge=1, le=200)
    REQUEST_TIMEOUT_DEFAULT: float = Field(default=8.0, gt=0, le=30)
    MAX_RESPONSE_BYTES: int = Field(default=5_000_000, ge=1, le=5_000_000)
    REQUESTS_PER_SECOND: float = Field(default=5.0, gt=0, le=10)
    MAX_REQUESTS_PER_SCAN: int = Field(default=500, ge=1, le=2000)
    MAX_SCAN_SECONDS: float = Field(default=300, gt=0, le=1800)
    MAX_REDIRECTS: int = Field(default=5, ge=0, le=10)

    # --- Reports ---
    REPORTS_DIR: str = "./generated_reports"

    @field_validator("JWT_SECRET_KEY")
    @classmethod
    def replace_placeholder_secret(cls, value: str) -> str:
        if len(value) < 32 or value.startswith("CHANGE_ME"):
            return token_urlsafe(48)
        return value

    @field_validator("DATABASE_URL")
    @classmethod
    def absolute_sqlite_path(cls, value: str) -> str:
        if value.startswith("sqlite:///./"):
            return f"sqlite:///{(BACKEND_DIR / value[len('sqlite:///./'):]).as_posix()}"
        return value

    @field_validator("REPORTS_DIR")
    @classmethod
    def absolute_reports_path(cls, value: str) -> str:
        path = Path(value)
        return str(path if path.is_absolute() else BACKEND_DIR / path)

    @field_validator("TARGET_PROFILES_FILE")
    @classmethod
    def absolute_profiles_path(cls, value):
        if value is None:
            return None
        path = Path(value)
        return str(path if path.is_absolute() else BACKEND_DIR / path)

    @property
    def authorized_targets_list(self) -> List[str]:
        return [t.strip().lower() for t in self.AUTHORIZED_TARGETS.split(",") if t.strip()]

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
