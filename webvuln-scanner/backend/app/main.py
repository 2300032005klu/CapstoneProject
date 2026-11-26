from __future__ import annotations
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import admin, auth, contact, dashboard, reports, scans, workspace
from app.config import settings
from app.database.database import init_db
from app.services.recovery import recover_interrupted_scans
from app.utils.logging import configure_logging, get_logger

configure_logging()
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app):
    init_db()
    recovered = recover_interrupted_scans()
    if recovered:
        logger.warning("Marked %s interrupted lab scan(s) as failed; findings retained.", recovered)
    logger.info("Backend started. Authorized targets: %s", settings.authorized_targets_list)
    yield

app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "Educational, authorized-use-only web application vulnerability scanner. "
        "Only scan applications you own or have explicit permission to test."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health", tags=["health"])
def health():
    return {"status": "ok", "app": settings.APP_NAME}


app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(reports.router)
app.include_router(dashboard.router)
app.include_router(workspace.router)
app.include_router(admin.router)
app.include_router(contact.router)
app.include_router(contact.admin_router)
