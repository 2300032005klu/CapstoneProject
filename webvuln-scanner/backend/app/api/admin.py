from __future__ import annotations

import datetime as dt
from collections import Counter
import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import case, func, text
from sqlalchemy.orm import Session

from app.api.deps import get_current_admin
from app.config import settings
from app.database.database import get_db
from app.models.scan_log import ScanLog
from app.models.scan import Scan, ScanStatus
from app.models.form import FormRecord
from app.models.page import Page
from app.models.target_validation_event import TargetValidationEvent
from app.models.user import User
from app.models.vulnerability import Severity, Vulnerability
from app.services.auth_service import hash_password
from app.services.report_generator import (
    PDF_REPORT_LAYOUT_VERSION,
    generate_html_report,
    generate_pdf_report,
)
from app.schemas.target_profile import TargetProfile

router = APIRouter(prefix="/api/admin", tags=["admin"])


class AdminUserCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    role: str = Field(default="user", pattern=r"^user$")
    is_active: bool = True


class AdminUserUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    email: EmailStr | None = None
    role: str | None = Field(default=None, pattern=r"^user$")
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=8, max_length=128)


def _user_view(user: User, scan_count: int) -> dict:
    return {
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at,
        "scan_count": scan_count,
    }


@router.get("/summary")
def summary(db: Session = Depends(get_db), admin: User = Depends(get_current_admin)):
    user_counts = db.query(
        func.count(User.id),
        func.coalesce(func.sum(case((User.is_active.is_(True), 1), else_=0)), 0),
        func.coalesce(func.sum(case((User.role == "admin", 1), else_=0)), 0),
    ).one()
    status_counts = Counter({
        status_value.value: count
        for status_value, count in db.query(Scan.status, func.count(Scan.id)).group_by(Scan.status).all()
    })
    severity_counts = Counter({
        severity.value: count
        for severity, count in db.query(Vulnerability.severity, func.count(Vulnerability.id)).group_by(Vulnerability.severity).all()
    })
    terminal_scans = status_counts[ScanStatus.COMPLETED.value] + status_counts[ScanStatus.FAILED.value]
    recent_scans = (
        db.query(Scan, User.name, User.email)
        .join(User, Scan.owner_id == User.id)
        .order_by(Scan.created_at.desc())
        .limit(10)
        .all()
    )
    total_scans = sum(status_counts.values())
    total_findings = sum(severity_counts.values())
    return {
        "total_users": user_counts[0],
        "active_users": int(user_counts[1]),
        "admin_users": int(user_counts[2]),
        "total_scans": total_scans,
        "running_scans": status_counts[ScanStatus.RUNNING.value],
        "pending_scans": status_counts[ScanStatus.QUEUED.value],
        "completed_scans": status_counts[ScanStatus.COMPLETED.value],
        "failed_scans": status_counts[ScanStatus.FAILED.value],
        "cancelled_scans": status_counts[ScanStatus.CANCELLED.value],
        "success_rate": round(status_counts[ScanStatus.COMPLETED.value] / terminal_scans, 4) if terminal_scans else None,
        "failure_rate": round(status_counts[ScanStatus.FAILED.value] / terminal_scans, 4) if terminal_scans else None,
        "total_findings": total_findings,
        "severity_distribution": {severity.value: severity_counts[severity.value] for severity in Severity},
        "recent_activity": [
            {
                "id": scan.id,
                "name": scan.name,
                "target_url": scan.target_url,
                "status": scan.status.value,
                "findings_count": scan.findings_count,
                "created_at": scan.created_at,
                "owner_name": owner_name,
                "owner_email": owner_email,
            }
            for scan, owner_name, owner_email in recent_scans
        ],
    }


@router.get("/users")
def list_users(
    search: str = Query(default="", max_length=255),
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    query = db.query(User)
    if search:
        term = f"%{search.lower()}%"
        query = query.filter(func.lower(User.name).contains(term.lower()) | func.lower(User.email).contains(term.lower()))
    users = query.order_by(User.created_at.desc()).all()
    scan_counts = dict(db.query(Scan.owner_id, func.count(Scan.id)).group_by(Scan.owner_id).all())
    return [_user_view(user, scan_counts.get(user.id, 0)) for user in users]


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_user(
    payload: AdminUserCreate,
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    email = str(payload.email).lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=400, detail="An account with this email already exists.")
    user = User(
        name=payload.name,
        email=email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=payload.is_active,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return _user_view(user, db.query(func.count(Scan.id)).filter(Scan.owner_id == user.id).scalar() or 0)


@router.patch("/users/{user_id}")
def update_user(
    user_id: int,
    payload: AdminUserUpdate,
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if user.email == settings.ADMIN_EMAIL.lower():
        if payload.email is not None or payload.password is not None or payload.role is not None or payload.is_active is not None:
            raise HTTPException(status_code=400, detail="The configured administrator account is managed by server environment settings.")
    if user.role == "admin" and payload.role == "user":
        admin_count = db.query(User).filter(User.role == "admin", User.is_active == True).count()
        if admin_count <= 1:
            raise HTTPException(status_code=400, detail="At least one active administrator is required.")
    if payload.email is not None:
        email = str(payload.email).lower()
        existing = db.query(User).filter(User.email == email, User.id != user.id).first()
        if existing:
            raise HTTPException(status_code=400, detail="An account with this email already exists.")
        user.email = email
    if payload.name is not None:
        user.name = payload.name
    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        if user.id == admin.id and payload.is_active is False:
            raise HTTPException(status_code=400, detail="You cannot deactivate your own administrator account.")
        user.is_active = payload.is_active
    if payload.password is not None:
        user.password_hash = hash_password(payload.password)
    db.commit()
    db.refresh(user)
    return _user_view(user, db.query(func.count(Scan.id)).filter(Scan.owner_id == user.id).scalar() or 0)


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if user.id == admin.id:
        raise HTTPException(status_code=400, detail="You cannot delete your own administrator account.")
    if user.role == "admin":
        admin_count = db.query(User).filter(User.role == "admin", User.is_active == True).count()
        if admin_count <= 1:
            raise HTTPException(status_code=400, detail="At least one active administrator is required.")
    db.delete(user)
    db.commit()
    return None


@router.get("/scans")
def list_scans(
    username: str = Query(default="", max_length=255),
    target: str = Query(default="", max_length=1000),
    scan_status: str = Query(default="", alias="status", max_length=30),
    scan_date: dt.date | None = Query(default=None, alias="date"),
    severity: str = Query(default="", max_length=30),
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    query = db.query(Scan).join(User, Scan.owner_id == User.id)
    if username:
        term = f"%{username.lower()}%"
        query = query.filter(func.lower(User.name).like(term) | func.lower(User.email).like(term))
    if target:
        query = query.filter(func.lower(Scan.target_url).like(f"%{target.lower()}%"))
    if scan_status:
        normalized_status = scan_status.upper()
        if normalized_status not in {item.value for item in ScanStatus}:
            raise HTTPException(status_code=400, detail="Unknown scan status.")
        query = query.filter(Scan.status == ScanStatus(normalized_status))
    if scan_date:
        query = query.filter(func.date(Scan.created_at) == scan_date.isoformat())
    if severity:
        try:
            selected_severity = next(item for item in Severity if item.value.lower() == severity.lower())
        except StopIteration:
            raise HTTPException(status_code=400, detail="Unknown severity.") from None
        query = query.filter(Scan.vulnerabilities.any(Vulnerability.severity == selected_severity))
    scans = query.order_by(Scan.created_at.desc()).limit(500).all()
    return [
        {
            "id": scan.id,
            "name": scan.name,
            "target_url": scan.target_url,
            "status": scan.status.value,
            "phase": scan.phase,
            "progress_percent": scan.progress_percent,
            "findings_count": scan.findings_count,
            "owner_id": scan.owner_id,
            "owner_email": scan.owner.email if scan.owner else None,
            "created_at": scan.created_at,
            "finished_at": scan.finished_at,
        }
        for scan in scans
    ]


@router.get("/scans/{scan_id}")
def scan_details(
    scan_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    findings = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).order_by(Vulnerability.created_at.desc()).all()
    logs = db.query(ScanLog).filter(ScanLog.scan_id == scan.id).order_by(ScanLog.created_at.asc()).all()
    return {
        "id": scan.id,
        "name": scan.name,
        "target_url": scan.target_url,
        "target_profile": scan.target_profile,
        "status": scan.status.value,
        "phase": scan.phase,
        "progress_percent": scan.progress_percent,
        "modules": scan.modules_list,
        "max_depth": scan.max_depth,
        "max_pages": scan.max_pages,
        "request_timeout": scan.request_timeout,
        "pages_discovered": scan.pages_discovered,
        "forms_discovered": scan.forms_discovered,
        "requests_sent": scan.requests_sent,
        "findings_count": scan.findings_count,
        "error_message": scan.error_message,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "created_at": scan.created_at,
        "owner": {
            "id": scan.owner.id,
            "name": scan.owner.name,
            "email": scan.owner.email,
        } if scan.owner else None,
        "findings": [
            {
                "id": finding.id,
                "type": finding.type,
                "title": finding.title,
                "scanner_module": finding.scanner_module,
                "status": finding.status,
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "url": finding.url,
                "method": finding.method,
                "parameter": finding.parameter,
                "description": finding.description,
                "impact": finding.impact,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
                "created_at": finding.created_at,
            }
            for finding in findings
        ],
        "pages": [
            {
                "id": page.id,
                "url": page.url,
                "parent_url": page.parent_url,
                "depth": page.depth,
                "method": page.method,
                "status_code": page.status_code,
                "content_type": page.content_type,
                "response_time_ms": page.response_time_ms,
            }
            for page in db.query(Page).filter(Page.scan_id == scan.id).order_by(Page.depth, Page.id).all()
        ],
        "forms": [
            {
                "id": form.id,
                "page_id": form.page_id,
                "action": form.action,
                "method": form.method,
                "parameters": [
                    {"name": parameter.name, "input_type": parameter.input_type}
                    for parameter in form.parameters
                ],
            }
            for form in db.query(FormRecord).filter(FormRecord.scan_id == scan.id).order_by(FormRecord.id).all()
        ],
        "logs": [
            {"level": log.level, "message": log.message, "created_at": log.created_at}
            for log in logs
        ],
    }


@router.get("/scans/{scan_id}/report")
def admin_html_report(
    scan_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.status != ScanStatus.COMPLETED:
        raise HTTPException(status_code=409, detail="Reports are only available for completed scans.")
    path = generate_html_report(db, scan)
    with open(path, "r", encoding="utf-8") as report_file:
        return HTMLResponse(content=report_file.read())


@router.get("/scans/{scan_id}/report/pdf")
def admin_pdf_report(
    scan_id: int,
    theme: str = Query(default="light", pattern="^(light|dark)$"),
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.status != ScanStatus.COMPLETED:
        raise HTTPException(status_code=409, detail="Reports are only available for completed scans.")
    path = generate_pdf_report(db, scan, theme)
    return FileResponse(
        path,
        media_type="application/pdf",
        filename=f"vulnerability-scan-{scan.id}.pdf",
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
            "X-Report-Layout-Version": PDF_REPORT_LAYOUT_VERSION,
        },
    )


@router.get("/analytics")
def analytics(db: Session = Depends(get_db), admin: User = Depends(get_current_admin)):
    since = dt.datetime.utcnow() - dt.timedelta(days=29)
    findings = db.query(Vulnerability).all()
    category_counts = Counter(
        "XSS" if item.scanner_module == "xss"
        else "Injection" if item.scanner_module == "sqli"
        else "Access Control" if item.scanner_module == "access"
        else "Other"
        for item in findings
    )
    severity_counts = Counter(item.severity.value for item in findings)
    frequent_types = Counter(item.type for item in findings)
    daily_rows = (
        db.query(func.date(Vulnerability.created_at), func.count(Vulnerability.id))
        .filter(Vulnerability.created_at >= since)
        .group_by(func.date(Vulnerability.created_at))
        .all()
    )
    trend = {day.isoformat(): {"findings": 0} for day in (
        (since.date() + dt.timedelta(days=offset) for offset in range(30))
    )}
    for day_value, count in daily_rows:
        if day_value:
            trend[str(day_value)] = {"findings": int(count)}
    target_rows = (
        db.query(Scan.target_url, func.count(Vulnerability.id), func.count(func.distinct(Scan.id)))
        .join(Vulnerability, Vulnerability.scan_id == Scan.id)
        .group_by(Scan.target_url)
        .order_by(func.count(Vulnerability.id).desc())
        .limit(10)
        .all()
    )
    top_targets = []
    for url, finding_count, scan_count in target_rows:
        target_scans = (
            db.query(Scan)
            .filter(Scan.target_url == url)
            .order_by(Scan.created_at.desc())
            .limit(10)
            .all()
        )
        top_targets.append({
            "target_url": url,
            "findings": int(finding_count),
            "scans": int(scan_count),
            "comparisons": [
                {
                    "id": scan.id,
                    "status": scan.status.value,
                    "findings": scan.findings_count,
                    "severity_distribution": {
                        severity.value: sum(1 for finding in scan.vulnerabilities if finding.severity == severity)
                        for severity in Severity
                    },
                    "created_at": scan.created_at,
                }
                for scan in target_scans
            ],
        })
    return {
        "total_findings": len(findings),
        "category_distribution": dict(category_counts),
        "severity_distribution": {severity.value: severity_counts[severity.value] for severity in Severity},
        "most_common_categories": [
            {"category": category, "count": count}
            for category, count in frequent_types.most_common(10)
        ],
        "finding_trend": [{"date": date, **values} for date, values in trend.items()],
        "top_targets": top_targets,
    }


@router.get("/health")
def scanner_health(db: Session = Depends(get_db), admin: User = Depends(get_current_admin)):
    try:
        db.execute(text("SELECT 1")).scalar_one()
        database_status = "available"
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Database health check failed: {type(exc).__name__}.") from None
    status_counts = Counter(value for (value,) in db.query(Scan.status).all())
    recent_errors = (
        db.query(ScanLog, Scan)
        .join(Scan, Scan.id == ScanLog.scan_id)
        .filter(ScanLog.level == "ERROR")
        .order_by(ScanLog.created_at.desc())
        .limit(10)
        .all()
    )
    return {
        "api_status": "available",
        "database_status": database_status,
        "worker_heartbeat_available": False,
        "worker_status_note": "No worker heartbeat is stored; queued and running counts are database records only.",
        "pending_scans": status_counts[ScanStatus.QUEUED],
        "running_scans": status_counts[ScanStatus.RUNNING],
        "failed_scans": status_counts[ScanStatus.FAILED],
        "recent_errors": [
            {
                "scan_id": scan.id,
                "owner_email": scan.owner.email if scan.owner else None,
                "created_at": log.created_at,
                "message": log.message,
            }
            for log, scan in recent_errors
        ],
    }


@router.get("/target-profiles")
def target_profiles(db: Session = Depends(get_db), admin: User = Depends(get_current_admin)):
    if not settings.TARGET_PROFILES_FILE:
        return {"configured": False, "profiles": []}
    try:
        raw = json.loads(Path(settings.TARGET_PROFILES_FILE).read_text(encoding="utf-8"))
        profiles = [(name, TargetProfile.model_validate(value)) for name, value in raw.items()]
    except (OSError, ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=503, detail="Operator-configured target profiles are unavailable or invalid.") from None
    records = []
    for name, profile in profiles:
        scans = db.query(Scan).filter(Scan.target_profile == name).order_by(Scan.created_at.desc()).all()
        users = {}
        for scan in scans:
            if scan.owner:
                users[scan.owner.id] = {
                    "user_id": scan.owner.id,
                    "username": scan.owner.name,
                    "email": scan.owner.email,
                }
        records.append({
            "name": name,
            "target_url": profile.origin,
            "scope": "operator-configured, shared lab profile",
            "access_checks": len(profile.access_checks),
            "users": list(users.values()),
            "scan_count": len(scans),
            "recent_scans": [
                {
                    "id": scan.id,
                    "target_url": scan.target_url,
                    "owner_email": scan.owner.email if scan.owner else None,
                    "status": scan.status.value,
                    "created_at": scan.created_at,
                }
                for scan in scans[:10]
            ],
        })
    return {"configured": True, "profiles": records}


@router.get("/target-rejections")
def target_rejections(
    username: str = Query(default="", max_length=255),
    target: str = Query(default="", max_length=1000),
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    query = db.query(TargetValidationEvent)
    if username:
        query = query.filter(func.lower(TargetValidationEvent.owner_email).like(f"%{username.lower()}%"))
    if target:
        query = query.filter(func.lower(TargetValidationEvent.target_url).like(f"%{target.lower()}%"))
    events = query.order_by(TargetValidationEvent.created_at.desc()).limit(200).all()
    return [
        {
            "id": event.id,
            "owner_id": event.owner_id,
            "owner_email": event.owner_email,
            "target_url": event.target_url,
            "reason": event.reason,
            "created_at": event.created_at,
        }
        for event in events
    ]


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.status not in {ScanStatus.QUEUED, ScanStatus.RUNNING}:
        raise HTTPException(status_code=409, detail="Only queued or running scans can be cancelled.")
    scan.status = ScanStatus.CANCELLED
    scan.finished_at = dt.datetime.utcnow()
    db.commit()
    db.refresh(scan)
    return {"id": scan.id, "status": scan.status.value}


@router.delete("/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(get_current_admin),
):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.status == ScanStatus.RUNNING:
        raise HTTPException(status_code=409, detail="Cancel the active scan before deleting it.")
    db.delete(scan)
    db.commit()
    return None
