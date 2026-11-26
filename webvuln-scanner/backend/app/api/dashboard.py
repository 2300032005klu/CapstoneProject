from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.database import get_db
from app.models.scan import Scan, ScanStatus
from app.models.user import User
from app.models.vulnerability import Severity, Vulnerability
from app.schemas.vulnerability import DashboardSummary

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummary)
def dashboard_summary(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scans = db.query(Scan).filter(Scan.owner_id == user.id).all()
    scan_ids = [s.id for s in scans]

    vulns: list[Vulnerability] = []
    if scan_ids:
        vulns = db.query(Vulnerability).filter(Vulnerability.scan_id.in_(scan_ids)).all()

    sev_counter = Counter(v.severity.value for v in vulns)
    type_counter = Counter(v.type for v in vulns)

    recent = sorted(scans, key=lambda s: s.created_at, reverse=True)[:10]
    recent_scans = [
        {
            "id": s.id,
            "name": s.name,
            "target_url": s.target_url,
            "created_at": s.created_at.isoformat(),
            "status": s.status.value,
            "findings_count": s.findings_count,
        }
        for s in recent
    ]

    return DashboardSummary(
        total_scans=len(scans),
        completed_scans=sum(1 for s in scans if s.status == ScanStatus.COMPLETED),
        running_scans=sum(1 for s in scans if s.status == ScanStatus.RUNNING),
        failed_scans=sum(1 for s in scans if s.status == ScanStatus.FAILED),
        total_vulnerabilities=len(vulns),
        critical=sev_counter.get(Severity.CRITICAL.value, 0),
        high=sev_counter.get(Severity.HIGH.value, 0),
        medium=sev_counter.get(Severity.MEDIUM.value, 0),
        low=sev_counter.get(Severity.LOW.value, 0),
        informational=sev_counter.get(Severity.INFO.value, 0),
        severity_distribution=dict(sev_counter),
        vuln_type_distribution=dict(type_counter),
        recent_scans=recent_scans,
    )
