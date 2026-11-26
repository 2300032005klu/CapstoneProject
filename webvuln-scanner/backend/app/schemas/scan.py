from __future__ import annotations

import datetime as dt

from pydantic import BaseModel, Field, field_validator

from app.config import settings

VALID_MODULES = {"sqli", "xss", "access", "headers", "ssl", "cookies", "info", "dirs"}


class ScanCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    target_url: str = Field(min_length=1, max_length=1000)
    target_profile: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,100}$")
    max_depth: int = Field(default=2, ge=0)
    request_timeout: float = Field(default=8.0, gt=0, le=30, allow_inf_nan=False)
    max_pages: int = Field(default=50, ge=1)
    modules: list[str] = Field(default_factory=lambda: sorted(VALID_MODULES - {"access"}))

    @field_validator("max_depth")
    @classmethod
    def clamp_depth(cls, v: int) -> int:
        return min(v, settings.MAX_CRAWL_DEPTH_LIMIT)

    @field_validator("max_pages")
    @classmethod
    def clamp_pages(cls, v: int) -> int:
        return min(v, settings.MAX_PAGES_LIMIT)

    @field_validator("modules")
    @classmethod
    def validate_modules(cls, v: list[str]) -> list[str]:
        cleaned = [m.strip().lower() for m in v if m.strip()]
        invalid = set(cleaned) - VALID_MODULES
        if invalid:
            raise ValueError(f"Unknown scan modules: {sorted(invalid)}")
        if not cleaned:
            raise ValueError("At least one scan module must be selected.")
        return list(dict.fromkeys(cleaned))


class ScanOut(BaseModel):
    id: int
    name: str
    target_url: str
    target_profile: str | None
    max_depth: int
    request_timeout: float
    max_pages: int
    modules: str
    status: str
    phase: str
    progress_percent: int
    pages_discovered: int
    forms_discovered: int
    requests_sent: int
    findings_count: int
    high_critical_count: int = 0
    error_message: str | None
    started_at: dt.datetime | None
    finished_at: dt.datetime | None
    created_at: dt.datetime

    class Config:
        from_attributes = True


class ScanLogOut(BaseModel):
    level: str
    message: str
    created_at: dt.datetime

    class Config:
        from_attributes = True


class PageOut(BaseModel):
    id: int
    url: str
    parent_url: str | None
    depth: int
    method: str
    status_code: int | None
    content_type: str | None
    response_time_ms: float | None

    class Config:
        from_attributes = True
