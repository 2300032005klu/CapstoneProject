from __future__ import annotations
import datetime as dt
from urllib.parse import urlsplit, urlunsplit

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.database import get_db
from app.models.page import Page
from app.models.scan import Scan, ScanStatus
from app.models.user import User
from app.models.target_validation_event import TargetValidationEvent
from app.schemas.scan import PageOut, ScanCreateRequest, ScanLogOut, ScanOut
from app.schemas.target_profile import load_target_profile
from app.services.scanner import run_scan
from app.utils.validation import validate_target_url

router = APIRouter(prefix="/api/scans", tags=["scans"])


def _record_rejected_target(db: Session, user: User, target_url: str, reason: str) -> None:
    try:
        parsed = urlsplit(target_url)
        hostname = parsed.hostname or ""
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        authority = f"{hostname}:{parsed.port}" if parsed.port else hostname
        safe_url = urlunsplit((parsed.scheme, authority, parsed.path, "", ""))
    except (TypeError, ValueError):
        safe_url = "(malformed URL)"
    db.add(TargetValidationEvent(
        owner_id=user.id,
        owner_email=user.email,
        target_url=safe_url[:1000],
        reason=reason[:2000],
    ))
    db.commit()


def _check_profile(name, target_url, modules):
    try:
        profile = load_target_profile(name, target_url)
        if "access" in modules and (profile is None or not profile.access_checks):
            raise ValueError("Access-control scanning requires an operator-configured target profile with fixed checks.")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@router.post("/validate-target")
def validate_target(
    payload: dict[str, str],
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    result = validate_target_url(payload.get("target_url", ""))
    if not result.allowed:
        _record_rejected_target(db, user, payload.get("target_url", ""), result.reason)
        raise HTTPException(status_code=400, detail=result.reason)
    return {"allowed": True, "reason": result.reason}


@router.post("", response_model=ScanOut, status_code=201)
def create_scan(payload: ScanCreateRequest, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    validation = validate_target_url(payload.target_url)
    if not validation.allowed:
        _record_rejected_target(db, user, payload.target_url, validation.reason)
        raise HTTPException(
            status_code=400,
            detail=(
                f"Target URL is not authorized for scanning: {validation.reason} "
                "Only scan applications that you own or have explicit permission to test."
            ),
        )

    try:
        _check_profile(payload.target_profile, payload.target_url, payload.modules)
    except HTTPException as exc:
        _record_rejected_target(db, user, payload.target_url, str(exc.detail))
        raise
    scan = Scan(
        owner_id=user.id,
        name=payload.name,
        target_url=payload.target_url,
        target_profile=payload.target_profile,
        max_depth=payload.max_depth,
        request_timeout=payload.request_timeout,
        max_pages=payload.max_pages,
        modules=",".join(payload.modules),
        status=ScanStatus.QUEUED,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


@router.get("", response_model=list[ScanOut])
def list_scans(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return db.query(Scan).filter(Scan.owner_id == user.id).order_by(Scan.created_at.desc()).all()


def _get_owned_scan(scan_id: int, db: Session, user: User) -> Scan:
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.owner_id == user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return _get_owned_scan(scan_id, db, user)


@router.post("/{scan_id}/start", response_model=ScanOut)
def start_scan(scan_id: int, background_tasks: BackgroundTasks, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _get_owned_scan(scan_id, db, user)
    validation = validate_target_url(scan.target_url)
    if not validation.allowed:
        raise HTTPException(status_code=400, detail=validation.reason)
    # Terminal scans are immutable history. Create a new scan for another attempt.
    try:
        _check_profile(scan.target_profile, scan.target_url, scan.modules_list)
    except HTTPException as exc:
        _record_rejected_target(db, user, scan.target_url, str(exc.detail))
        raise
    claimed = db.query(Scan).filter(Scan.id == scan.id, Scan.status == ScanStatus.QUEUED).update(
        {Scan.status: ScanStatus.RUNNING, Scan.error_message: None}, synchronize_session=False)
    if not claimed:
        db.rollback()
        raise HTTPException(status_code=409, detail="Only a queued scan can be started. Create a new scan to retry.")
    db.commit()
    db.refresh(scan)

    background_tasks.add_task(run_scan, scan.id)
    return scan


@router.post("/{scan_id}/cancel", response_model=ScanOut)
def cancel_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _get_owned_scan(scan_id, db, user)
    if scan.status not in (ScanStatus.QUEUED, ScanStatus.RUNNING):
        raise HTTPException(status_code=400, detail="Only queued or running scans can be cancelled.")
    # The HTTP client checks this state before each request and while streaming.
    scan.status = ScanStatus.CANCELLED
    scan.finished_at = dt.datetime.utcnow()
    db.commit()
    return scan


@router.delete("/{scan_id}", status_code=204)
def delete_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _get_owned_scan(scan_id, db, user)
    if scan.status == ScanStatus.RUNNING:
        raise HTTPException(status_code=409, detail="Cancel the active scan before deleting it.")
    db.delete(scan)
    db.commit()
    return None


@router.get("/{scan_id}/pages", response_model=list[PageOut])
def get_scan_pages(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _get_owned_scan(scan_id, db, user)
    return db.query(Page).filter(Page.scan_id == scan.id).all()


@router.get("/{scan_id}/logs", response_model=list[ScanLogOut])
def get_scan_logs(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _get_owned_scan(scan_id, db, user)
    return sorted(scan.logs, key=lambda l: l.created_at)
