from __future__ import annotations

import os

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.database import get_db
from app.models.scan import Scan, ScanStatus
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.schemas.vulnerability import VulnerabilityOut
from app.services.report_generator import (
    PDF_REPORT_LAYOUT_VERSION,
    generate_html_report,
    generate_pdf_report,
)
from app.services.severity import severity_rank

router = APIRouter(prefix="/api", tags=["reports"])


def _get_owned_scan(scan_id: int, db: Session, user: User) -> Scan:
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.owner_id == user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@router.get("/scans/{scan_id}/vulnerabilities", response_model=list[VulnerabilityOut])
def list_vulnerabilities(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _get_owned_scan(scan_id, db, user)
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    vulns.sort(key=lambda v: severity_rank(v.severity), reverse=True)
    return vulns


@router.get("/vulnerabilities/{vuln_id}", response_model=VulnerabilityOut)
def get_vulnerability(vuln_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    vuln = (
        db.query(Vulnerability)
        .join(Scan, Scan.id == Vulnerability.scan_id)
        .filter(Vulnerability.id == vuln_id, Scan.owner_id == user.id)
        .first()
    )
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    return vuln


@router.get("/scans/{scan_id}/report", response_class=HTMLResponse)
def get_html_report(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _get_owned_scan(scan_id, db, user)
    if scan.status != ScanStatus.COMPLETED:
        raise HTTPException(status_code=400, detail="Report is only available for completed scans.")
    path = generate_html_report(db, scan)
    with open(path, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())


@router.get("/scans/{scan_id}/report/pdf")
def get_pdf_report(
    scan_id: int,
    theme: str = Query(default="light", pattern="^(light|dark)$"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    scan = _get_owned_scan(scan_id, db, user)
    if scan.status != ScanStatus.COMPLETED:
        raise HTTPException(status_code=400, detail="Report is only available for completed scans.")
    path = generate_pdf_report(db, scan, theme)
    filename = f"vulnerability-scan-{scan.id}.pdf"
    return FileResponse(
        path,
        media_type="application/pdf",
        filename=filename,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
            "X-Report-Layout-Version": PDF_REPORT_LAYOUT_VERSION,
        },
    )
