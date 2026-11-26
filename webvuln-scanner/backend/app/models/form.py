from __future__ import annotations

import datetime as dt

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.database import Base


class FormRecord(Base):
    __tablename__ = "forms"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False)
    page_id: Mapped[int] = mapped_column(ForeignKey("pages.id"), nullable=False)

    action: Mapped[str] = mapped_column(String(2000))
    method: Mapped[str] = mapped_column(String(10), default="GET")

    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=dt.datetime.utcnow)

    scan = relationship("Scan", back_populates="forms")
    page = relationship("Page", back_populates="forms")
    parameters = relationship("Parameter", back_populates="form", cascade="all, delete-orphan")


class Parameter(Base):
    __tablename__ = "parameters"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    form_id: Mapped[int] = mapped_column(ForeignKey("forms.id"), nullable=False)

    name: Mapped[str] = mapped_column(String(300))
    input_type: Mapped[str] = mapped_column(String(50), default="text")
    default_value: Mapped[str | None] = mapped_column(String(500), nullable=True)

    form = relationship("FormRecord", back_populates="parameters")
