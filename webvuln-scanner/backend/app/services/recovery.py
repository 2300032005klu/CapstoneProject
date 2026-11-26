"""Startup reconciliation for the documented single-process lab backend."""
from datetime import datetime, timezone

from app.database import database
from app.models.scan import Scan, ScanStatus
from app.models.scan_log import ScanLog


def recover_interrupted_scans():
    with database.SessionLocal() as db:
        scans = db.query(Scan).filter(Scan.status == ScanStatus.RUNNING).all()
        for scan in scans:
            scan.status = ScanStatus.FAILED
            scan.error_message = "Scan interrupted by backend shutdown/restart. Committed findings retained; create a new scan to retry."
            scan.finished_at = datetime.now(timezone.utc).replace(tzinfo=None)
            db.add(ScanLog(scan_id=scan.id, level="WARNING", message=scan.error_message))
        db.commit()
        return len(scans)
