"""
Database engine & session management.

Uses SQLAlchemy in a way that is agnostic to the underlying DB engine,
so switching DATABASE_URL from sqlite:/// to postgresql+psycopg2://
requires no code changes elsewhere in the app.
"""
from __future__ import annotations

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import settings

connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}

engine = create_engine(settings.DATABASE_URL, connect_args=connect_args, future=True)
if engine.dialect.name == "sqlite":
    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    # Import models so they're registered on Base.metadata before create_all
    from app.models import (
        google_account,
        user,
        scan,
        page,
        form,
        vulnerability,
        scan_log,
        report,
        target_validation_event,
        contact_message,
    )  # noqa: F401

    Base.metadata.create_all(bind=engine)
    # Small, additive migration for the shipped SQLite database. No data is dropped.
    if engine.dialect.name == "sqlite":
        user_columns = {c["name"] for c in inspect(engine).get_columns("users")}
        with engine.begin() as connection:
            if "role" not in user_columns:
                connection.execute(text("ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'user'"))
            if "is_active" not in user_columns:
                connection.execute(text("ALTER TABLE users ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT 1"))
        columns = {c["name"] for c in inspect(engine).get_columns("vulnerabilities")}
        with engine.begin() as connection:
            for name, default in (("scanner_module", "legacy"), ("status", "Potential")):
                if name not in columns:
                    connection.execute(text(f"ALTER TABLE vulnerabilities ADD COLUMN {name} VARCHAR(50) NOT NULL DEFAULT '{default}'"))
            scan_columns = {c["name"] for c in inspect(connection).get_columns("scans")}
            if "target_profile" not in scan_columns:
                connection.execute(text("ALTER TABLE scans ADD COLUMN target_profile VARCHAR(100)"))

    # Ensure exactly one credential-controlled administrator account exists.
    from app.models.user import User
    from app.services.auth_service import hash_password

    with SessionLocal() as db:
        admin = db.query(User).filter(User.email == settings.ADMIN_EMAIL.lower()).first()
        if admin is None:
            db.add(User(
                name=settings.ADMIN_NAME,
                email=settings.ADMIN_EMAIL.lower(),
                password_hash=hash_password(settings.ADMIN_PASSWORD),
                role="admin",
                is_active=True,
            ))
        else:
            admin.name = settings.ADMIN_NAME
            admin.password_hash = hash_password(settings.ADMIN_PASSWORD)
            admin.role = "admin"
            admin.is_active = True
        db.commit()
