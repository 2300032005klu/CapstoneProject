from __future__ import annotations

import datetime as dt
import enum

from sqlalchemy import DateTime, Enum, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.database import Base


class ScanStatus(str, enum.Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class ScanPhase(str, enum.Enum):
    INITIALIZING = "Initializing"
    CRAWLING = "Crawling"
    DISCOVERING_FORMS = "Discovering Forms"
    TESTING_SQLI = "Testing SQL Injection"
    TESTING_XSS = "Testing XSS"
    TESTING_ACCESS_CONTROL = "Testing Access Control"
    CHECKING_HEADERS = "Checking Headers"
    CHECKING_COOKIES = "Checking Cookies"
    CHECKING_SSL = "Checking SSL"
    CHECKING_INFO_DISCLOSURE = "Checking Information Disclosure"
    CHECKING_DIRECTORY_EXPOSURE = "Checking Directory Exposure"
    ANALYZING = "Analyzing Results"
    GENERATING_REPORT = "Generating Report"
    DONE = "Done"


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    target_url: Mapped[str] = mapped_column(String(1000), nullable=False)
    target_profile: Mapped[str | None] = mapped_column(String(100), nullable=True)

    max_depth: Mapped[int] = mapped_column(Integer, default=2)
    request_timeout: Mapped[float] = mapped_column(Float, default=8.0)
    max_pages: Mapped[int] = mapped_column(Integer, default=50)

    # comma-separated module keys, e.g. "sqli,xss,headers,ssl,cookies,info,dirs"
    modules: Mapped[str] = mapped_column(String(500), default="sqli,xss,headers,ssl,cookies,info,dirs")

    status: Mapped[ScanStatus] = mapped_column(Enum(ScanStatus), default=ScanStatus.QUEUED)
    phase: Mapped[str] = mapped_column(String(50), default=ScanPhase.INITIALIZING.value)
    progress_percent: Mapped[int] = mapped_column(Integer, default=0)

    pages_discovered: Mapped[int] = mapped_column(Integer, default=0)
    forms_discovered: Mapped[int] = mapped_column(Integer, default=0)
    requests_sent: Mapped[int] = mapped_column(Integer, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)

    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=dt.datetime.utcnow)

    owner = relationship("User", back_populates="scans")
    pages = relationship("Page", back_populates="scan", cascade="all, delete-orphan")
    forms = relationship("FormRecord", back_populates="scan", cascade="all, delete-orphan")
    vulnerabilities = relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")
    logs = relationship("ScanLog", back_populates="scan", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="scan", cascade="all, delete-orphan")

    @property
    def high_critical_count(self) -> int:
        return sum(v.severity.value in {"High", "Critical"} for v in self.vulnerabilities)

    @property
    def modules_list(self) -> list[str]:
        return [m.strip() for m in self.modules.split(",") if m.strip()]
